package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Zenoglyphs-VM/zvm-core/devnet"
	"github.com/Zenoglyphs-VM/zvm-core/znn"
)

const (
	maxSignerFileBytes = 64 << 10
	maxSignerAccounts  = 128
	maxDevnetKeyIndex  = 1<<31 - 1 // The remaining bit is reserved for hardened derivation.
)

type signerOptions struct {
	file         string
	devnet       bool
	count, first uint
}

func (s signerOptions) load(flags *flag.FlagSet) ([]*znn.KeyPair, error) {
	if (s.file != "") == s.devnet {
		return nil, errors.New("choose exactly one of -signer-file or -devnet-signers")
	}
	if !s.devnet {
		var fixtureFlag string
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "accounts" || f.Name == "first-index" {
				fixtureFlag = f.Name
			}
		})
		if fixtureFlag != "" {
			return nil, fmt.Errorf("-%s requires -devnet-signers", fixtureFlag)
		}
		return loadSignerFile(s.file)
	}
	if s.count == 0 || s.count > maxSignerAccounts {
		return nil, fmt.Errorf("devnet account count must be between 1 and %d", maxSignerAccounts)
	}
	if s.first > maxDevnetKeyIndex || s.count-1 > maxDevnetKeyIndex-s.first {
		return nil, errors.New("devnet account range exceeds the supported derivation indexes")
	}
	keys := make([]*znn.KeyPair, s.count)
	for i := range keys {
		keys[i] = devnet.Key(uint32(s.first + uint(i)))
	}
	return keys, nil
}

func checkSignerFile(info os.FileInfo) error {
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("the signer file must be a regular file accessible only to its owner")
	}
	if info.Size() > maxSignerFileBytes {
		return errors.New("the signer file exceeds 64 KiB")
	}
	return nil
}

func loadSignerFile(path string) ([]*znn.KeyPair, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("cannot access the signer file")
	}
	if err := checkSignerFile(info); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the signer file")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("the signer file changed while opening it")
	}
	if err := checkSignerFile(opened); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxSignerFileBytes+1))
	defer clear(raw)
	if err != nil {
		return nil, errors.New("cannot read the signer file")
	}
	if len(raw) > maxSignerFileBytes {
		return nil, errors.New("the signer file exceeds 64 KiB")
	}
	return parseSignerSeeds(raw)
}

func parseSignerSeeds(raw []byte) ([]*znn.KeyPair, error) {
	var keys []*znn.KeyPair
	seen := make(map[znn.Address]bool)
	for i, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(keys) == maxSignerAccounts {
			return nil, fmt.Errorf("the signer file contains more than %d signing accounts", maxSignerAccounts)
		}
		var seed [ed25519.SeedSize]byte
		if len(line) != hex.EncodedLen(len(seed)) {
			return nil, fmt.Errorf("invalid signing seed on line %d", i+1)
		}
		if _, err := hex.Decode(seed[:], line); err != nil {
			clear(seed[:])
			return nil, fmt.Errorf("invalid signing seed on line %d", i+1)
		}
		key := znn.KeyFromSeed(seed[:])
		clear(seed[:])
		if seen[key.Address] {
			return nil, fmt.Errorf("duplicate signing account on line %d", i+1)
		}
		seen[key.Address] = true
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("the signer file contains no signing accounts")
	}
	return keys, nil
}
