package main

import (
	"bytes"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcceptanceCLI(t *testing.T) {
	f := testfixture.New(t, func(body map[string]any) {
		for _, key := range []string{"channel", "rules_version", "mode", "reason_codes", "stages", "observation_set_hash", "producers", "evidence_hashes", "supersedes"} {
			delete(body, key)
		}
		body["kind"], body["party"], body["outcome"] = "acceptance", "buyer", "VERIFIED"
		body["decision"] = map[string]any{"orn": "TEST-000002", "hash": strings.Repeat("a", 64)}
		body["actor"] = map[string]any{"type": "party_user", "ref_hash": strings.Repeat("b", 64)}
	})
	dir := t.TempDir()
	for name, value := range map[string]any{"receipt": f.Receipt, "keys": f.Manifest} {
		if err := os.WriteFile(filepath.Join(dir, name), testfixture.JSON(t, value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, stderr bytes.Buffer
	code := run([]string{"receipt", filepath.Join(dir, "receipt"), "--keys", filepath.Join(dir, "keys")}, &out, &stderr)
	if code != 0 || stderr.Len() != 0 || !strings.Contains(out.String(), "acceptance of TEST-000002 (VERIFIED)") || !strings.HasSuffix(out.String(), "VALID\n") {
		t.Fatalf("exit=%d output=%s stderr=%s", code, out.String(), stderr.String())
	}
}

func TestAcceptanceDecisionFailures(t *testing.T) {
	root := testfixture.Vectors
	for _, tc := range []struct{ source, decision, code string }{
		{"acceptance.json", "acceptance.json", "RECEIPT-INVALID"},
		{"receipt-1.json", "receipt-1.json", "RECEIPT-INVALID"},
		{"acceptance.json", "missing-field.json", "RECEIPT-INVALID"},
		{"acceptance.json", "wrong-key.json", "SIGNATURE-INVALID"},
		{"acceptance-byte-flipped.json", "missing", "HASH-MISMATCH"},
	} {
		var out, stderr bytes.Buffer
		code := run([]string{"receipt", filepath.Join(root, tc.source), "--keys", filepath.Join(root, "keys.json"), "--decision", filepath.Join(root, tc.decision)}, &out, &stderr)
		if code != 1 || stderr.Len() != 0 || !strings.HasSuffix(out.String(), "TAMPERED: "+tc.code+"\n") {
			t.Fatalf("%+v: exit=%d output=%s stderr=%s", tc, code, out.String(), stderr.String())
		}
	}
	var out, stderr bytes.Buffer
	args := []string{"receipt", filepath.Join(root, "acceptance.json"), "--keys", filepath.Join(root, "keys.json"), "--decision", filepath.Join(t.TempDir(), "missing")}
	if code := run(args, &out, &stderr); code != 1 || stderr.String() != "Cannot read the decision receipt.\n" {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	for _, extra := range [][]string{{"--decision", "again"}, {"--decision", ""}} {
		if _, ok := verificationPaths(append(args, extra...), false); ok {
			t.Fatal("accepted duplicate or empty decision path")
		}
	}
	if _, ok := verificationPaths(append(args, "--proof", "proof"), true); ok {
		t.Fatal("inclusion accepted --decision")
	}
}
