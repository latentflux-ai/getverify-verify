package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestInclusionCLI(t *testing.T) {
	f := testfixture.New(t)
	proof := testfixture.Proof(t, f, 1, 0)
	dir := t.TempDir()
	receipt, keys, p := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "keys.json"), filepath.Join(dir, "proof.json")
	for path, value := range map[string]any{receipt: f.Receipt, keys: f.Manifest, p: proof} {
		if err := os.WriteFile(path, testfixture.JSON(t, value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"receipt", "inclusion"} {
		var out, stderr bytes.Buffer
		code := run([]string{command, receipt, "--proof", p, "--keys", keys}, &out, &stderr)
		want := "Receipt \"TEST-000001\" (log \"00000000-0000-4000-8000-000000000001\", sequence 1)\n  [ok] receipt format and schema\n  [ok] canonical body within 4096 bytes\n  [ok] content hash matches\n  [ok] signing key valid at issue time\n  [ok] signed by key \"test-key\" (valid from 2026-10-01T00:00:00Z)\n  [ok] inclusion proof format and receipt binding\n  [ok] Merkle root matches checkpoint\n  [ok] checkpoint signing key valid at issue time\n  [ok] checkpoint signature verified; included in checkpoint of 1 receipts issued 2026-10-13T00:00:00Z\nVALID\n"
		if code != 0 || out.String() != want || stderr.Len() != 0 {
			t.Fatalf("%s exit %d stdout %q stderr %q", command, code, out.String(), stderr.String())
		}
	}
	for _, args := range [][]string{{"inclusion", receipt, "--keys", keys}, {"receipt", receipt, "--keys", keys, "--proof"}, {"receipt", receipt, "--keys", keys, "--keys", keys}, {"inclusion", receipt, "--proof", p}} {
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 2 {
			t.Fatalf("%v: %d", args, code)
		}
	}
	if err := os.WriteFile(p, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	wantFailure := "  [ok] receipt format and schema\n  [ok] canonical body within 4096 bytes\n  [ok] content hash matches\n  [ok] signing key valid at issue time\n  [ok] signed by key \"test-key\" (valid from 2026-10-01T00:00:00Z)\n  [FAIL] PROOF-INVALID: inclusion proof format and receipt binding\n  [skipped] Merkle root matches checkpoint\n  [skipped] checkpoint signing key valid at issue time\n  [skipped] checkpoint signature matches\nTAMPERED: PROOF-INVALID\n"
	if code := run([]string{"inclusion", receipt, "--keys", keys, "--proof", p}, &out, &stderr); code != 1 || out.String() != wantFailure {
		t.Fatal(code, out.String())
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"inclusion", receipt, "--proof", p, "--keys", keys}, &out, &stderr); code != 1 || stderr.String() != "Cannot read the proof file.\n" {
		t.Fatal(code, stderr.String())
	}
}
