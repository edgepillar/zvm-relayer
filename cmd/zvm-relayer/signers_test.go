package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Zenoglyphs-VM/zvm-core/devnet"
	"github.com/Zenoglyphs-VM/zvm-core/znn"
)

func writeSignerFixture(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signers")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignerFileUsesTheConfiguredRosterOrder(t *testing.T) {
	first, second := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	path := writeSignerFixture(t, hex.EncodeToString(first)+"\r\n\n"+hex.EncodeToString(second)+"\n", 0600)
	options := signerOptions{file: path}
	keys, err := options.load(flag.NewFlagSet("fixture", flag.ContinueOnError))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].Address != znn.KeyFromSeed(first).Address || keys[1].Address != znn.KeyFromSeed(second).Address {
		t.Fatal("configured account order was not preserved")
	}
}

func TestSignerFileRejectsInvalidInputsWithoutPrintingContents(t *testing.T) {
	fixture := strings.Repeat("11", 32)
	for _, tt := range []struct {
		name, content, message string
		mode                   os.FileMode
	}{
		{"blank", "\n", "no signing accounts", 0600},
		{"wrong length", fixture[2:], "invalid signing seed on line 1", 0600},
		{"invalid hex after a valid line", fixture + "\n" + strings.Repeat("gg", 32), "invalid signing seed on line 2", 0600},
		{"duplicate", fixture + "\n" + strings.ToUpper(fixture), "duplicate signing account on line 2", 0600},
		{"oversize", strings.Repeat(" ", maxSignerFileBytes+1), "exceeds 64 KiB", 0600},
		{"group readable", fixture, "accessible only to its owner", 0640},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := writeSignerFixture(t, tt.content, tt.mode)
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			keys, err := loadSignerFile(path)
			if err == nil || len(keys) != 0 || !strings.Contains(err.Error(), tt.message) {
				t.Fatalf("unexpected signer-file result: %v", err)
			}
			if strings.Contains(err.Error(), fixture) || strings.Contains(err.Error(), path) {
				t.Fatal("signer diagnostic included private input")
			}
		})
	}
	if _, err := loadSignerFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("a directory did not fail as a signer file: %v", err)
	}
}

func TestOperatorRosterPreservesTheBoundedAccountLimit(t *testing.T) {
	var file strings.Builder
	var seed [32]byte
	for i := 0; i < maxSignerAccounts; i++ {
		seed[0] = byte(i)
		file.WriteString(hex.EncodeToString(seed[:]))
		file.WriteByte('\n')
	}
	path := writeSignerFixture(t, file.String(), 0400)
	if keys, err := loadSignerFile(path); err != nil || len(keys) != maxSignerAccounts {
		t.Fatalf("signer roster at the limit was refused: %v", err)
	}
	seed[0] = maxSignerAccounts
	file.WriteString(hex.EncodeToString(seed[:]))
	path = writeSignerFixture(t, file.String(), 0400)
	if keys, err := loadSignerFile(path); err == nil || len(keys) != 0 || !strings.Contains(err.Error(), "more than 128 signing accounts") {
		t.Fatalf("signer roster above the limit was not refused: %v", err)
	}
}

func TestDevnetSignersRequireExplicitSelectionAndBoundedIndexes(t *testing.T) {
	flags := flag.NewFlagSet("fixture", flag.ContinueOnError)
	flags.Uint("accounts", devnet.NumRelayers, "")
	flags.Uint("first-index", devnet.RelayerBase, "")
	_, err := (signerOptions{}).load(flags)
	if err == nil || !strings.Contains(err.Error(), "choose exactly one") {
		t.Fatalf("missing signer mode: %v", err)
	}
	if _, err := (signerOptions{file: "unused", devnet: true}).load(flags); err == nil {
		t.Fatal("conflicting signer modes were accepted")
	}
	if err := flags.Set("first-index", "2"); err != nil {
		t.Fatal(err)
	}
	if _, err := (signerOptions{file: "unused"}).load(flags); err == nil || !strings.Contains(err.Error(), "requires -devnet-signers") {
		t.Fatalf("fixture flag in operator mode: %v", err)
	}
	keys, err := (signerOptions{devnet: true, count: 2, first: devnet.RelayerBase}).load(flags)
	if err != nil || len(keys) != 2 || keys[1].Address != devnet.RelayerKey(1).Address {
		t.Fatalf("unexpected fixture roster: %v", err)
	}
	for _, options := range []signerOptions{
		{devnet: true, count: 0},
		{devnet: true, count: maxSignerAccounts + 1},
		{devnet: true, count: 2, first: maxDevnetKeyIndex},
		{devnet: true, count: 1, first: maxDevnetKeyIndex + 1},
	} {
		if _, err := options.load(flags); err == nil {
			t.Fatal("out-of-range fixture roster was accepted")
		}
	}
}

func TestRelayerChecksSignerSelectionBeforeLoadingConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	err := runRelayer([]string{"-config", path})
	if err == nil || !strings.Contains(err.Error(), "choose exactly one") {
		t.Fatalf("startup did not require a signer mode first: %v", err)
	}
	signerPath := writeSignerFixture(t, strings.Repeat("22", 32), 0600)
	err = runRelayer([]string{"-config", path, "-signer-file", signerPath})
	if err == nil || !strings.Contains(err.Error(), "missing.json") {
		t.Fatalf("startup did not reach config after loading the supplied signer file: %v", err)
	}
}
