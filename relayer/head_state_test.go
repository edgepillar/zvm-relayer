package relayer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

type accountResponseGate struct {
	ready   chan struct{}
	release chan struct{}
}

type admissionHeadFixture struct {
	mu          sync.Mutex
	header      *types.Header
	observation account
	nextReply   *accountResponseGate
}

func (f *admissionHeadFixture) switchHead(number, baseFee, balance, nonce uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.header = &types.Header{
		Number: new(big.Int).SetUint64(number), BaseFee: new(big.Int).SetUint64(baseFee),
		Difficulty: new(big.Int), GasLimit: 30_000_000, Time: number * 10,
	}
	f.observation = account{balance: new(big.Int).SetUint64(balance), nonce: nonce}
}

func (f *admissionHeadFixture) GetBlockByNumber(number rpc.BlockNumber, _ bool) (*types.Header, error) {
	if number != rpc.LatestBlockNumber {
		return nil, errors.New("fixture expects the latest header")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.header, nil
}

func (f *admissionHeadFixture) stateAt(reference rpc.BlockNumberOrHash) (account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if reference.BlockNumber != nil || reference.BlockHash == nil ||
		!reference.RequireCanonical || *reference.BlockHash != f.header.Hash() {
		return account{}, errors.New("account read requires the fixture's canonical block hash")
	}
	return f.observation, nil
}

func (f *admissionHeadFixture) GetBalance(_ common.Address, reference rpc.BlockNumberOrHash) (*hexutil.Big, error) {
	acct, err := f.stateAt(reference)
	return (*hexutil.Big)(acct.balance), err
}

func (f *admissionHeadFixture) GetTransactionCount(_ common.Address, reference rpc.BlockNumberOrHash) (hexutil.Uint64, error) {
	acct, err := f.stateAt(reference)
	return hexutil.Uint64(acct.nonce), err
}

func headAdmissionFixture(t *testing.T) (*Relayer, *admissionHeadFixture) {
	t.Helper()
	f := &admissionHeadFixture{}
	f.switchHead(20, 100, 1_000, 7)
	server := rpc.NewServer()
	t.Cleanup(server.Stop)
	if err := server.RegisterName("eth", f); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(req.Body, 16<<10))
		if err != nil {
			http.Error(w, "fixture request read failed", http.StatusBadRequest)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
			server.ServeHTTP(w, req)
			return
		}
		f.mu.Lock()
		gate := f.nextReply
		f.nextReply = nil
		f.mu.Unlock()
		if gate == nil {
			server.ServeHTTP(w, req)
			return
		}
		// Evaluate both reads before holding the reply in transport.
		reply := httptest.NewRecorder()
		server.ServeHTTP(reply, req)
		close(gate.ready)
		select {
		case <-gate.release:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(reply.Code)
			_, _ = w.Write(reply.Body.Bytes())
		case <-req.Context().Done():
		}
	}))
	t.Cleanup(httpServer.Close)
	client, err := ethclient.Dial(httpServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return testRelayer(client), f
}

func expireAdmissionHead(r *Relayer) {
	r.head.mu.Lock()
	r.head.fetched = time.Now().Add(-2 * time.Second)
	r.head.mu.Unlock()
}

func checkAdmissionAccount(t *testing.T, r *Relayer, address common.Address, number, baseFee, balance, nonce uint64) {
	t.Helper()
	header, observed, err := r.headFor(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	if header.Number.Uint64() != number || header.BaseFee.Uint64() != baseFee ||
		observed.balance.Uint64() != balance || observed.nonce != nonce {
		t.Fatalf("got block %s, base fee %s, balance %s and nonce %d", header.Number, header.BaseFee, observed.balance, observed.nonce)
	}
}

func TestAdmissionAccountFollowsCanonicalHeadReplacement(t *testing.T) {
	r, f := headAdmissionFixture(t)
	address := common.Address{19: 1}
	checkAdmissionAccount(t, r, address, 20, 100, 1_000, 7)
	f.switchHead(20, 110, 2_000, 8)
	expireAdmissionHead(r)
	checkAdmissionAccount(t, r, address, 20, 110, 2_000, 8)
	f.switchHead(19, 90, 0, 0)
	expireAdmissionHead(r)
	checkAdmissionAccount(t, r, address, 19, 90, 0, 0)
}

func TestAdmissionAccountDiscardsReplyFromReplacedHead(t *testing.T) {
	r, f := headAdmissionFixture(t)
	address := common.Address{19: 1}
	gate := &accountResponseGate{ready: make(chan struct{}), release: make(chan struct{})}
	f.mu.Lock()
	f.nextReply = gate
	f.mu.Unlock()
	var once sync.Once
	release := func() { once.Do(func() { close(gate.release) }) }
	defer release()
	result := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		_, _, err := r.headFor(ctx, address)
		result <- err
	}()
	select {
	case <-gate.ready:
	case <-ctx.Done():
		t.Fatal("account reply did not reach the transport gate")
	}
	f.switchHead(20, 110, 2_000, 8)
	expireAdmissionHead(r)
	checkAdmissionAccount(t, r, address, 20, 110, 2_000, 8)
	release()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "head changed") {
			t.Fatalf("the previous account observation retained authority: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("previous account reply did not complete")
	}
	checkAdmissionAccount(t, r, address, 20, 110, 2_000, 8)
}

func TestAdmissionAccountRefusesNullBalance(t *testing.T) {
	r, f := headAdmissionFixture(t)
	f.mu.Lock()
	f.observation.balance = nil
	f.mu.Unlock()
	_, _, err := r.headFor(t.Context(), common.Address{19: 1})
	if err == nil || len(r.head.accounts) != 0 {
		t.Fatalf("an incomplete account observation was accepted: %v", err)
	}
}
