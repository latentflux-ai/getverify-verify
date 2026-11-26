package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleFiles(t *testing.T) {
	examples := filepath.Join("..", "..", "examples")
	for _, args := range [][]string{
		{"receipt", filepath.Join(examples, "resolution.json"), "--keys", filepath.Join(examples, "keys.json"), "--superseded", filepath.Join(examples, "pending.json")},
		{"receipt", filepath.Join(examples, "resolution-acceptance.json"), "--keys", filepath.Join(examples, "keys.json"), "--decision", filepath.Join(examples, "resolution.json")},
		{"chain", filepath.Join(examples, "resolution-export.ndjson"), "--keys", filepath.Join(examples, "keys.json")},
		{"receipt", filepath.Join(examples, "acceptance.json"), "--keys", filepath.Join(examples, "keys.json"), "--decision", filepath.Join(examples, "receipt.json")},
		{"inclusion", filepath.Join(examples, "acceptance.json"), "--keys", filepath.Join(examples, "keys.json"), "--proof", filepath.Join(examples, "acceptance-proof.json")},
		{"chain", filepath.Join(examples, "mixed-export.ndjson"), "--keys", filepath.Join(examples, "keys.json")},
		{"receipt", filepath.Join(examples, "receipt.json"), "--keys", filepath.Join(examples, "keys.json"), "--proof", filepath.Join(examples, "proof.json"), "--quotes", filepath.Join(examples, "bundle.json")},
		{"chain", filepath.Join(examples, "export.ndjson"), "--keys", filepath.Join(examples, "keys.json")},
	} {
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 0 || !strings.Contains(out.String(), "VALID") || stderr.Len() != 0 {
			t.Fatal(code, out.String(), stderr.String())
		}
	}
	raw, err := os.ReadFile(filepath.Join(examples, "bundle.json")) //nolint:gosec // Read only the checked-in Synthetic fixture.
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte("Synthetic fixture"), []byte("Altered fixture"), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("sample quote not found")
	}
	path := filepath.Join(t.TempDir(), "changed.json")
	if err := os.WriteFile(path, changed, 0600); err != nil { //nolint:gosec // Test-owned file inside t.TempDir.
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"receipt", filepath.Join(examples, "receipt.json"), "--keys", filepath.Join(examples, "keys.json"), "--quotes", path}, &out, &stderr); code != 1 || !strings.HasSuffix(out.String(), "TAMPERED: QUOTE-MISMATCH\n") {
		t.Fatal(code, out.String())
	}
}

func TestLandingSampleOutput(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("examples/receipt-output.json")
	if err != nil {
		t.Fatal(err)
	}
	var example struct {
		Command string `json:"command"`
		Output  string `json:"output"`
	}
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(example.Command)
	if len(args) < 2 || args[0] != "getverify" {
		t.Fatal("invalid example command")
	}
	var out, stderr bytes.Buffer
	if code := run(args[1:], &out, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), stderr.String())
	}
	header, checks, found := strings.Cut(out.String(), "\n")
	if !found || !strings.HasPrefix(header, "Receipt ") || checks != example.Output+"\n" {
		t.Fatalf("sample CLI output drifted: got %q, want %q", checks, example.Output+"\n")
	}
}
