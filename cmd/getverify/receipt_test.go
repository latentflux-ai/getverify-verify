package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestReceiptCLI(t *testing.T) {
	f := testfixture.New(t)
	dir := t.TempDir()
	receipt, keys := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "keys.json")
	for path, data := range map[string][]byte{receipt: testfixture.JSON(t, f.Receipt), keys: testfixture.JSON(t, f.Manifest)} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	code := run([]string{"receipt", receipt, "--keys", keys}, &out, &errOut)
	want := "Receipt \"TEST-000001\" (log \"00000000-0000-4000-8000-000000000001\", sequence 1)\n  [ok] receipt format and schema\n  [ok] canonical body within 4096 bytes\n  [ok] content hash matches\n  [ok] signing key valid at issue time\n  [ok] signed by key \"test-key\" (valid from 2026-10-01T00:00:00Z)\nVALID\n"
	if code != 0 || out.String() != want || errOut.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errOut.String())
	}
	for _, args := range [][]string{{"receipt", receipt}, {"receipt"}, {"receipt", receipt, "--keys"}, {"receipt", receipt, "--unknown", "bundle.json", "--keys", keys}, {"receipt", receipt, "--keys", keys, "extra"}} {
		out.Reset()
		errOut.Reset()
		if got := run(args, &out, &errOut); got != 2 {
			t.Fatalf("%v: exit %d", args, got)
		}
	}
	out.Reset()
	errOut.Reset()
	if got := run([]string{"receipt", filepath.Join(dir, "missing"), "--keys", keys}, &out, &errOut); got != 1 {
		t.Fatal(got)
	}
}

func TestReceiptCLIFailureOutput(t *testing.T) {
	dir := t.TempDir()
	receipt, keys := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "keys.json")
	if err := os.WriteFile(receipt, []byte(`{"body":null}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte(`{"keys":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	args := []string{"receipt", receipt, "--keys", keys}
	want := "  [FAIL] RECEIPT-INVALID: receipt format and schema\n  [skipped] canonical body within 4096 bytes\n  [skipped] content hash matches\n  [skipped] signing key valid at issue time\n  [skipped] signature matches\nTAMPERED: RECEIPT-INVALID\n"
	if code := run(args, &out, &errOut); code != 1 || out.String() != want || errOut.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errOut.String())
	}
	if code := run(args, failingWriter{}, &errOut); code != 1 {
		t.Fatal(code)
	}
	if err := os.Remove(keys); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run(args, &out, &errOut); code != 1 || out.Len() != 0 || errOut.String() != "Cannot read the key manifest.\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errOut.String())
	}
}
