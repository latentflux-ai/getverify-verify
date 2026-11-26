package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestResolutionCLI(t *testing.T) {
	for _, outcome := range []string{"verified", "rejected"} {
		var out, stderr bytes.Buffer
		root := testfixture.Vectors
		code := run([]string{"receipt", filepath.Join(root, "resolution-"+outcome+".json"), "--keys", filepath.Join(root, "keys.json"), "--superseded", filepath.Join(root, "resolution-pending-decision.json")}, &out, &stderr)
		if code != 0 || stderr.Len() != 0 || !strings.Contains(out.String(), "resolution of 7Q2K-000001 ("+strings.ToUpper(outcome)+")") || !strings.HasSuffix(out.String(), "VALID\n") {
			t.Fatalf("exit=%d output=%s stderr=%s", code, out.String(), stderr.String())
		}
	}
}

func TestSupersededFailures(t *testing.T) {
	root := testfixture.Vectors
	for _, tc := range []struct{ source, target, code string }{
		{"resolution-verified.json", "acceptance.json", "RECEIPT-INVALID"},
		{"resolution-verified.json", "resolution-verified.json", "RECEIPT-INVALID"},
		{"receipt-1.json", "receipt-1.json", "RECEIPT-INVALID"},
		{"resolution-verified.json", "missing-field.json", "RECEIPT-INVALID"},
		{"resolution-verified.json", "wrong-key.json", "SIGNATURE-INVALID"},
		{"resolution-byte-flipped.json", "missing", "HASH-MISMATCH"},
	} {
		var out, stderr bytes.Buffer
		code := run([]string{"receipt", filepath.Join(root, tc.source), "--keys", filepath.Join(root, "keys.json"), "--superseded", filepath.Join(root, tc.target)}, &out, &stderr)
		if code != 1 || stderr.Len() != 0 || !strings.HasSuffix(out.String(), "TAMPERED: "+tc.code+"\n") {
			t.Fatalf("%+v: exit=%d output=%s stderr=%s", tc, code, out.String(), stderr.String())
		}
	}
	var out, stderr bytes.Buffer
	args := []string{"receipt", filepath.Join(root, "resolution-verified.json"), "--keys", filepath.Join(root, "keys.json"), "--superseded", filepath.Join(t.TempDir(), "missing")}
	if code := run(args, &out, &stderr); code != 1 || stderr.String() != "Cannot read the superseded receipt.\n" {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	for _, extra := range [][]string{{"--superseded", "again"}, {"--superseded", ""}} {
		if _, ok := verificationPaths(append(args, extra...), false); ok {
			t.Fatal("accepted duplicate or empty superseded path")
		}
	}
	if _, ok := verificationPaths(append(args, "--proof", "proof"), true); ok {
		t.Fatal("inclusion accepted --superseded")
	}
}

func TestResolutionAcceptanceTarget(t *testing.T) {
	// A resolution is authenticated before its digest is compared by --decision.
	root := testfixture.Vectors
	path := filepath.Join(root, "resolution-byte-flipped.json")
	var out, stderr bytes.Buffer
	if code := run([]string{"receipt", filepath.Join(root, "resolution-acceptance.json"), "--keys", filepath.Join(root, "keys.json"), "--decision", path}, &out, &stderr); code != 1 || !strings.Contains(out.String(), "TAMPERED: HASH-MISMATCH") {
		t.Fatalf("exit=%d output=%s stderr=%s", code, out.String(), stderr.String())
	}
}
