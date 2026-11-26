package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestQuotesCLI(t *testing.T) {
	f, bundle := testfixture.Quotes(t, "private synthetic text")
	dir := t.TempDir()
	receipt, keys, quotes := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "keys.json"), filepath.Join(dir, "bundle.json")
	for path, value := range map[string]any{receipt: f.Receipt, keys: f.Manifest, quotes: bundle} {
		if err := os.WriteFile(path, testfixture.JSON(t, value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"receipt", receipt, "--quotes", quotes, "--keys", keys}, &out, &stderr); code != 0 || !strings.HasSuffix(out.String(), "  [ok] 1 of 1 distinct quote commitments match\nVALID\n") || strings.Contains(out.String(), "private synthetic") {
		t.Fatal(code, out.String(), stderr.String())
	}
	if err := os.WriteFile(quotes, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"receipt", receipt, "--keys", keys, "--quotes", quotes}, &out, &stderr); code != 1 || !strings.HasSuffix(out.String(), "TAMPERED: QUOTE-MISMATCH\n") {
		t.Fatal(code, out.String())
	}
}

func TestChainCLI(t *testing.T) {
	entries, manifest := testfixture.Chain(t, 2)
	dir := t.TempDir()
	export, keys := filepath.Join(dir, "export.ndjson"), filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keys, testfixture.JSON(t, manifest), 0600); err != nil {
		t.Fatal(err)
	}
	first, second := string(testfixture.JSON(t, entries[0].Receipt)), string(testfixture.JSON(t, entries[1].Receipt))
	cases := []struct {
		input  string
		code   int
		output string
	}{
		{first + "\n" + second + "\n", 0, "  [ok] receipt at position 1\n  [ok] receipt at position 2\nVALID: 2 receipts in one chain\n"},
		{first + "\r\n" + second, 0, "  [ok] receipt at position 1\n  [ok] receipt at position 2\nVALID: 2 receipts in one chain\n"},
		{"", 1, "  [FAIL] CHAIN-BROKEN at position 1\nTAMPERED: CHAIN-BROKEN at position 1\n"},
		{first + "\n" + first, 1, "  [ok] receipt at position 1\n  [FAIL] CHAIN-BROKEN at position 2\nTAMPERED: CHAIN-BROKEN at position 2\n"},
		{first + "\n\n" + second, 1, "  [ok] receipt at position 1\n  [FAIL] RECEIPT-INVALID at position 2\nTAMPERED: RECEIPT-INVALID at position 2\n"},
		{second, 1, "  [FAIL] CHAIN-BROKEN at position 1\nTAMPERED: CHAIN-BROKEN at position 1\n"},
	}
	for _, tc := range cases {
		if err := os.WriteFile(export, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		var out, stderr bytes.Buffer
		if got := run([]string{"chain", export, "--keys", keys}, &out, &stderr); got != tc.code || out.String() != tc.output || stderr.Len() != 0 {
			t.Fatalf("exit %d stdout %q stderr %q", got, out.String(), stderr.String())
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("private synthetic failure") }

func TestChainIOFailures(t *testing.T) {
	var out, stderr bytes.Buffer
	if got := verifyChainStream(failingReader{}, []byte(`{}`), &out, &stderr); got != 1 || stderr.String() != "Cannot read the log export at position 1.\n" || out.Len() != 0 {
		t.Fatal(got, out.String(), stderr.String())
	}
	entries, keys := testfixture.Chain(t, 1)
	raw := testfixture.JSON(t, entries[0].Receipt)
	if got := verifyChainStream(bytes.NewReader(raw), testfixture.JSON(t, keys), failingWriter{}, &stderr); got != 1 {
		t.Fatal(got)
	}
	out.Reset()
	stderr.Reset()
	// Pretty spacing can exceed bufio.Scanner's default token limit without
	// increasing the canonical receipt body; it must still verify.
	padded := strings.Repeat(" ", 70000) + string(raw)
	if got := verifyChainStream(strings.NewReader(padded), testfixture.JSON(t, keys), &out, &stderr); got != 0 {
		t.Fatal(got, stderr.String())
	}
}

func TestQuotesDoNotReplaceEarlierFailure(t *testing.T) {
	f, _ := testfixture.Quotes(t, "private synthetic quote")
	f.Receipt["signature"] = strings.Repeat("A", 86)
	dir := t.TempDir()
	receipt, keys := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "keys.json")
	for path, value := range map[string]any{receipt: f.Receipt, keys: f.Manifest} {
		if err := os.WriteFile(path, testfixture.JSON(t, value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, stderr bytes.Buffer
	code := run([]string{"receipt", receipt, "--keys", keys, "--quotes", filepath.Join(dir, "missing.json")}, &out, &stderr)
	if code != 1 || !strings.HasSuffix(out.String(), "  [skipped] distinct quote commitments match\nTAMPERED: SIGNATURE-INVALID\n") || stderr.Len() != 0 {
		t.Fatal(code, out.String(), stderr.String())
	}
}

func TestQuoteAndProofCLI(t *testing.T) {
	f, bundle := testfixture.Quotes(t, "private synthetic quote")
	proof := testfixture.Proof(t, f, 1, 0)
	dir := t.TempDir()
	receipt, keys, quotes, p := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "keys.json"), filepath.Join(dir, "bundle.json"), filepath.Join(dir, "proof.json")
	for path, value := range map[string]any{receipt: f.Receipt, keys: f.Manifest, quotes: bundle, p: proof} {
		if err := os.WriteFile(path, testfixture.JSON(t, value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, stderr bytes.Buffer
	code := run([]string{"receipt", receipt, "--quotes", quotes, "--proof", p, "--keys", keys}, &out, &stderr)
	want := "Receipt \"TEST-000001\" (log \"00000000-0000-4000-8000-000000000001\", sequence 1)\n  [ok] receipt format and schema\n  [ok] canonical body within 4096 bytes\n  [ok] content hash matches\n  [ok] signing key valid at issue time\n  [ok] signed by key \"test-key\" (valid from 2026-10-01T00:00:00Z)\n  [ok] inclusion proof format and receipt binding\n  [ok] Merkle root matches checkpoint\n  [ok] checkpoint signing key valid at issue time\n  [ok] checkpoint signature verified; included in checkpoint of 1 receipts issued 2026-10-13T00:00:00Z\n  [ok] 1 of 1 distinct quote commitments match\nVALID\n"
	if code != 0 || out.String() != want || stderr.Len() != 0 {
		t.Fatal(code, out.String(), stderr.String())
	}
	for _, args := range [][]string{
		{"receipt", receipt, "--keys", keys, "--quotes", quotes, "--quotes", quotes},
		{"receipt", receipt, "--keys", keys, "--quotes"},
		{"inclusion", receipt, "--keys", keys, "--proof", p, "--quotes", quotes},
		{"chain", receipt, "--keys", keys, "--quotes", quotes},
		{"chain", receipt},
	} {
		if got := run(args, &out, &stderr); got != 2 {
			t.Fatal(args, got)
		}
	}
	if err := os.Remove(quotes); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run([]string{"receipt", receipt, "--keys", keys, "--quotes", quotes}, &out, &stderr); code != 1 || stderr.String() != "Cannot read the quote bundle.\n" {
		t.Fatal(code, stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := run([]string{"chain", filepath.Join(dir, "missing"), "--keys", keys}, &out, &stderr); code != 1 || stderr.String() != "Cannot read the log export.\n" {
		t.Fatal(code, stderr.String())
	}
	if err := os.Remove(keys); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run([]string{"chain", receipt, "--keys", keys}, &out, &stderr); code != 1 || stderr.String() != "Cannot read the key manifest.\n" {
		t.Fatal(code, stderr.String())
	}
}
