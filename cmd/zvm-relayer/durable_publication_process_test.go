package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zenoglyphs-VM/zvm-core/derive"
	"github.com/Zenoglyphs-VM/zvm-core/rollup"
	"github.com/Zenoglyphs-VM/zvm-core/znn"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const operatorFixtureBasePlasma = 173_001

// This owned loopback fixture verifies publications signed by the production
// CLI with a freshly generated key from an owner-only signer file.
type durablePublicationFixture struct {
	base                               *recoveryProcessFixture
	server                             *httptest.Server
	mode                               string
	signerFile                         string
	publicKey                          ed25519.PublicKey
	higher                             []byte
	mu                                 sync.Mutex
	blocks                             []*znn.AccountBlock
	attempts, verified                 int
	plasmaQuotes                       int
	quotedData                         []byte
	entered, release, finished         chan struct{}
	enterOnce, releaseOnce, finishOnce sync.Once
}

func newDurablePublicationFixture(t *testing.T, mode string) *durablePublicationFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := private.Seed()
	encodedSeed := hex.AppendEncode(nil, seed)
	clear(seed)
	clear(private)
	signerFile := filepath.Join(t.TempDir(), "signers")
	err = os.WriteFile(signerFile, encodedSeed, 0400)
	clear(encodedSeed)
	if err != nil {
		t.Fatal("could not provision the synthetic signer file")
	}
	base := newRecoveryProcessFixtureForAccount(t, "volatile", znn.PubKeyToAddress(public))
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(tip int64) []byte {
		to := common.Address{7}
		tx, err := types.SignNewTx(key, types.LatestSignerForChainID(big.NewInt(recoveryProcessChain)), &types.DynamicFeeTx{
			ChainID: big.NewInt(recoveryProcessChain), Nonce: 0, Gas: 21000, GasFeeCap: big.NewInt(tip + 1), GasTipCap: big.NewInt(tip), To: &to, Value: big.NewInt(1)})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	base.raw = sign(1)
	tx := new(types.Transaction)
	if err := tx.UnmarshalBinary(base.raw); err != nil {
		t.Fatal(err)
	}
	base.hash = tx.Hash()
	f := &durablePublicationFixture{base: base, mode: mode, signerFile: signerFile, publicKey: public, higher: sign(5), blocks: append([]*znn.AccountBlock(nil), base.blocks...),
		entered: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
	f.server = httptest.NewServer(http.HandlerFunc(f.nom))
	t.Cleanup(func() { f.releaseOnce.Do(func() { close(f.release) }); f.server.Close() })
	return f
}

func (f *durablePublicationFixture) nom(w http.ResponseWriter, request *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(request.Body, (32<<10)+1))
	if err != nil || len(raw) > 32<<10 {
		f.base.t.Error("owned publication request limit refused")
		return
	}
	var in recoveryProcessRequest
	if json.Unmarshal(raw, &in) != nil {
		f.base.t.Error("owned publication request refused")
		return
	}
	var result any
	switch in.Method {
	case "embedded.plasma.getRequiredPoWForAccountBlock":
		var quote znn.RequiredPoWParam
		if len(in.Params) != 1 || json.Unmarshal(in.Params[0], &quote) != nil ||
			quote.Address != znn.PubKeyToAddress(f.publicKey) || quote.BlockType != znn.BlockTypeUserSend ||
			quote.ToAddress != rollup.Inbox || len(quote.Data) == 0 {
			f.base.t.Error("unexpected operator plasma quote")
			return
		}
		f.mu.Lock()
		f.plasmaQuotes++
		f.quotedData = quote.Data
		f.mu.Unlock()
		result = znn.RequiredPoW{AvailablePlasma: 105_000_000, BasePlasma: operatorFixtureBasePlasma}
	case "ledger.publishRawTransaction":
		f.mu.Lock()
		f.attempts++
		var block znn.AccountBlock
		valid := len(in.Params) == 1 && json.Unmarshal(in.Params[0], &block) == nil
		last := f.blocks[len(f.blocks)-1]
		valid = valid && block.Version == 1 && block.ChainIdentifier == 69 && block.BlockType == znn.BlockTypeUserSend &&
			block.Address == last.Address && block.ToAddress == rollup.Inbox && block.Height == last.Height+1 && block.PreviousHash == last.Hash &&
			block.MomentumAcknowledged.Height == 10 && block.Amount != nil && block.AmountBig().Sign() == 0 &&
			block.TokenStandard == znn.ZeroTokenStandard && len(block.DescendantBlocks) == 0 &&
			block.BasePlasma == operatorFixtureBasePlasma && block.UsedPlasma == operatorFixtureBasePlasma &&
			f.plasmaQuotes == 1 && bytes.Equal(f.quotedData, block.Data) &&
			bytes.Equal(block.PublicKey, f.publicKey) && block.ComputeHash() == block.Hash && ed25519.Verify(f.publicKey, block.Hash[:], block.Signature)
		if valid {
			valid = len(block.Data) > 1 && block.Data[0] == derive.MsgBatch
			if valid {
				payloads, decodeErr := derive.DecodeBatch(block.Data[1:], 1<<20, false)
				valid = decodeErr == nil && len(payloads) == 1 && bytes.Equal(payloads[0], f.base.raw)
			}
		}
		if !valid || f.attempts != 1 {
			f.mu.Unlock()
			f.base.t.Error("actual production publication changed signature, chain, payload or write count")
			return
		}
		f.verified++
		if f.mode != "unaccepted" {
			f.blocks = append(f.blocks, &block)
		}
		f.mu.Unlock()
		f.enterOnce.Do(func() { close(f.entered) })
		defer f.finishOnce.Do(func() { close(f.finished) })
		if f.mode != "acknowledged" {
			select {
			case <-f.release:
			case <-request.Context().Done():
				return
			}
		}
	case "ledger.getFrontierAccountBlock":
		f.base.frontiers.Add(1)
		f.mu.Lock()
		result = f.blocks[len(f.blocks)-1]
		f.mu.Unlock()
	case "ledger.getAccountBlocksByHeight":
		f.base.pages.Add(1)
		var from, count uint64
		f.mu.Lock()
		if len(in.Params) != 3 || json.Unmarshal(in.Params[1], &from) != nil || json.Unmarshal(in.Params[2], &count) != nil || from < 1 || count > 64 || from-1+count > uint64(len(f.blocks)) {
			f.mu.Unlock()
			f.base.t.Error("owned publication history page refused")
			return
		}
		result = znn.BlockList{Count: uint64(len(f.blocks)), List: append([]*znn.AccountBlock(nil), f.blocks[from-1:from-1+count]...)}
		f.mu.Unlock()
	case "ledger.getAccountBlockByHash":
		var hash znn.Hash
		if len(in.Params) != 1 || json.Unmarshal(in.Params[0], &hash) != nil {
			f.base.t.Error("owned publication hash request refused")
			return
		}
		f.mu.Lock()
		for _, block := range f.blocks {
			if block.Hash == hash {
				result = block
			}
		}
		f.mu.Unlock()
	case "ledger.getUnconfirmedBlocksByAddress":
		f.mu.Lock()
		var pending []*znn.AccountBlock
		if len(f.blocks) > 130 {
			pending = append(pending, f.blocks[130:]...)
		}
		result = znn.BlockList{Count: uint64(len(pending)), List: pending}
		f.mu.Unlock()
	default:
		request.Body = io.NopCloser(bytes.NewReader(raw))
		f.base.nom(w, request)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": in.ID, "result": result})
}

func (f *durablePublicationFixture) start(binary, directory string) *recoveryOwnedProcess {
	return f.base.startWithSigners(binary, "65536", []string{"-signer-file", f.signerFile}, "-l1", f.server.URL, "-max-wait", "1ms", "-admission-store", directory)
}

func durablePublicationReplacementRefused(t *testing.T, p *recoveryOwnedProcess, raw []byte) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "eth_sendRawTransaction", "params": []string{hexutil.Encode(raw)}})
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Post(p.url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal("replacement response unavailable")
	}
	defer response.Body.Close()
	var reply struct {
		Result json.RawMessage
		Error  *rpcError
	}
	if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&reply) != nil || reply.Error == nil || reply.Error.Code != -32000 || !strings.Contains(reply.Error.Message, "being published") || len(reply.Result) != 0 {
		t.Fatal("actual publication reservation accepted a replacement")
	}
}

func durablePublicationWaitPosted(t *testing.T, p *recoveryOwnedProcess) {
	t.Helper()
	waitForDurablePublication(t, p.url)
}

func waitForDurablePublication(t *testing.T, url string) recoveryStatus {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		status := readRecoveryStatus(t, url)
		if status.Ready && status.AdmissionDurable && status.AdmissionMode == "local-sync" && status.Queued == 0 && status.PostedPending == 1 {
			return status
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("actual acknowledged publication did not reach posted state")
	return recoveryStatus{}
}

func TestDurablePublicationCLIProcesses(t *testing.T) {
	binary := os.Getenv("ZVM_RELAYER_RECOVERY_BINARY")
	if binary == "" {
		t.Skip("requires the declared actual race-instrumented production CLI job")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("production CLI binary must be explicit")
	}
	for _, mode := range []string{"unaccepted", "accepted", "acknowledged"} {
		t.Run(mode, func(t *testing.T) {
			f := newDurablePublicationFixture(t, mode)
			original := bytes.Clone(f.base.raw)
			directory := filepath.Join(t.TempDir(), "admissions")
			first := f.start(binary, directory)
			recoveryHTTPStatus(t, first.url+"/health", 200)
			if recoveryProcessSubmit(t, first, original) != f.base.hash {
				t.Fatal("original durable acknowledgement changed")
			}
			select {
			case <-f.entered:
			case <-time.After(6 * time.Second):
				t.Fatal("real CLI did not enter owned signed publication")
			}
			phase := byte(1)
			if mode == "acknowledged" {
				durablePublicationWaitPosted(t, first)
				phase = 2
			} else {
				durablePublicationReplacementRefused(t, first, f.higher)
				if recoveryProcessSubmit(t, first, original) != f.base.hash {
					t.Fatal("reserved original identity changed")
				}
			}
			first.kill(t)
			select {
			case <-f.finished:
			case <-time.After(3 * time.Second):
				t.Fatal("owned publication handler did not stop")
			}
			durableCLIStoredWire(t, directory, f.base.hash, original, phase)
			second := f.start(binary, directory)
			if mode == "unaccepted" {
				if second.wait(t) == nil {
					t.Fatal("unresolved publication was blindly restarted")
				}
				second.output.mu.Lock()
				diagnostic := second.output.buffer.String()
				second.output.mu.Unlock()
				if !strings.Contains(diagnostic, "durable admission publication outcome unresolved") {
					t.Fatal("restart did not refuse the actual unresolved publication")
				}
				durableCLIStoredWire(t, directory, f.base.hash, original, 1)
			} else {
				recoveryHTTPStatus(t, second.url+"/health", 200)
				durablePublicationWaitPosted(t, second)
				if recoveryProcessSubmit(t, second, original) != f.base.hash {
					t.Fatal("published original hash did not remain idempotent")
				}
				second.kill(t)
				durableCLIStoredWire(t, directory, f.base.hash, original, 2)
			}
			f.mu.Lock()
			attempts, verified, blocks, quotes := f.attempts, f.verified, len(f.blocks), f.plasmaQuotes
			f.mu.Unlock()
			wantBlocks := 131
			if mode == "unaccepted" {
				wantBlocks = 130
			}
			if attempts != 1 || verified != 1 || quotes != 1 || blocks != wantBlocks || f.base.writes.Load() != 0 || f.base.pages.Load() != 6 || !bytes.Equal(original, f.base.raw) {
				t.Fatal("publication restart repeated a write or lost complete exact-byte history")
			}
			forcedStops := 2
			if mode == "unaccepted" {
				forcedStops = 1
			}
			record := map[string]any{"case": mode, "process_lifetimes": 2, "processes_joined": 2, "forced_stops": forcedStops,
				"controlled_NoM_write_RPCs": 1, "verified_signed_publications": 1, "retained_account_blocks": wantBlocks, "complete_recovery_pages": 6,
				"signer_source": "owner-only synthetic file", "verified_plasma_quotes": quotes,
				"actual_retained_signed_bytes_equal": true, "original_hash_preserved": true, "blind_republication": false,
				"unresolved_restart_refused": mode == "unaccepted", "posted_restored": mode != "unaccepted", "concurrent_replacement_refused": mode != "acknowledged"}
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			t.Log("DURABLE-PUBLICATION-CLI " + string(raw))
		})
	}
}
