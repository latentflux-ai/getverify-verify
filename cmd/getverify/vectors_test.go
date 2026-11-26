package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
	"github.com/latentflux-ai/getverify-verify/internal/verify"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	root := testfixture.Vectors
	raw, err := os.ReadFile(filepath.Join(root, "manifest.json")) //nolint:gosec // Fixed repository fixture path.
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Order []string `json:"receipt_check_order"`
		Cases []struct {
			ID, Command string
			Inputs      map[string]string
			Expect      struct {
				Verdict, Code string
				Position      int
			}
		}
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"structure_and_schema", "canonical_body_size", "content_hash", "key_valid_at_issue", "signature"}
	if !reflect.DeepEqual(manifest.Order, wantOrder) {
		t.Fatalf("check order: %v", manifest.Order)
	}
	if len(manifest.Cases) != 120 {
		t.Fatalf("expected 120 cases, got %d", len(manifest.Cases))
	}
	for _, c := range manifest.Cases {
		t.Run(c.ID, func(t *testing.T) {
			input := "receipt"
			if c.Command == "chain" {
				input = "chain"
			}
			args := []string{c.Command, filepath.Join(root, c.Inputs[input])}
			for _, flag := range []string{"keys", "proof", "quotes", "decision", "superseded"} {
				if file, ok := c.Inputs[flag]; ok {
					args = append(args, "--"+flag, filepath.Join(root, file))
				}
			}
			if c.Command != "chain" {
				assertReceiptOrder(t, root, c.Inputs, manifest.Order)
			}
			var out, stderr bytes.Buffer
			exit := run(args, &out, &stderr)
			wantExit := 0
			if c.Expect.Verdict == "TAMPERED" {
				wantExit = 1
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			last := lines[len(lines)-1]
			want := c.Expect.Verdict
			if c.Expect.Code != "" {
				want += ": " + c.Expect.Code
			}
			if c.Expect.Position != 0 {
				want += fmt.Sprintf(" at position %d", c.Expect.Position)
			}
			if exit != wantExit || stderr.Len() != 0 || (last != want && (c.Command != "chain" || !strings.HasPrefix(last, want+":"))) {
				t.Fatalf("exit=%d stderr=%q output=%s; want %d %s", exit, stderr.String(), out.String(), wantExit, want)
			}
		})
	}
}

func assertReceiptOrder(t *testing.T, root string, inputs map[string]string, order []string) {
	t.Helper()
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(root, inputs[name])) //nolint:gosec // Paths from the checked-in vector manifest.
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	result := verify.Receipt(read("receipt"), read("keys"))
	names := map[string]string{
		"structure_and_schema": "receipt format and schema",
		"canonical_body_size":  "canonical body within 4096 bytes",
		"content_hash":         "content hash matches",
		"key_valid_at_issue":   "signing key valid at issue time",
		"signature":            "signature matches",
	}
	if len(result.Checks) != len(order) {
		t.Fatal("wrong number of receipt checks")
	}
	failed := false
	for i, check := range result.Checks {
		name := check.Name
		if strings.HasPrefix(name, "signed by key ") {
			name = "signature matches"
		}
		if name != names[order[i]] || check.Skipped != failed {
			t.Fatalf("check %d: %+v", i, check)
		}
		failed = failed || check.Code != ""
	}
}
