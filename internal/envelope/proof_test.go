package envelope_test

import (
	"encoding/json"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestProofParserRequiredFieldsAndTypes(t *testing.T) {
	for _, part := range []string{"proof", "checkpoint"} {
		fields := []string{"orn", "log_id", "leaf_index", "tree_size", "leaf_hash", "audit_path", "checkpoint"}
		if part == "checkpoint" {
			fields = []string{"log_id", "tree_size", "root_hash", "issued_at", "key_id", "signature"}
		}
		for _, field := range fields {
			for _, value := range []any{nil, true, []any{}, "", "bad"} {
				t.Run(part+"/"+field, func(t *testing.T) {
					f := testfixture.New(t)
					p := testfixture.Proof(t, f, 1, 0)
					target := p
					if part == "checkpoint" {
						target = p["checkpoint"].(map[string]any)
					}
					if value == nil {
						delete(target, field)
					} else {
						target[field] = value
					}
					// Signature contents and key lookup are checked after parsing.
					if part == "checkpoint" && (field == "signature" || field == "key_id") && value == "bad" {
						return
					}
					// An empty audit path is valid for a one-leaf tree.
					if field == "audit_path" {
						if _, ok := value.([]any); ok {
							return
						}
					}
					r, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
					if code != "" {
						t.Fatal(code)
					}
					if _, got := envelope.ParseProof(testfixture.JSON(t, p), r); got != envelope.ProofInvalid {
						t.Fatalf("%v got %s", value, got)
					}
				})
			}
		}
	}
}

func TestProofParserBoundaries(t *testing.T) {
	f := testfixture.New(t)
	p := testfixture.Proof(t, f, 1, 0)
	r, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
	if code != "" {
		t.Fatal(code)
	}
	for _, raw := range []string{`null`, `[]`, `{}`, `{"tree_size":1,"tree_size":2}`, `{"orn":"\ud800"}`} {
		if _, got := envelope.ParseProof([]byte(raw), r); got != envelope.ProofInvalid {
			t.Fatal(got)
		}
	}
	for _, field := range []string{"leaf_index", "tree_size"} {
		for _, value := range []any{nil, -1, 1.5, 9007199254740992.0, 0} {
			if field == "leaf_index" && value == 0 {
				continue
			}
			modified := testfixture.Proof(t, testfixture.New(t), 1, 0)
			modified[field] = value
			if _, got := envelope.ParseProof(testfixture.JSON(t, modified), r); got != envelope.ProofInvalid {
				t.Fatalf("%s=%v got %s", field, value, got)
			}
		}
	}
	p["audit_path"] = []string{"bad"}
	if _, got := envelope.ParseProof(testfixture.JSON(t, p), r); got != envelope.ProofInvalid {
		t.Fatal(got)
	}
	p["audit_path"] = []string{}
	for _, missing := range []string{"orn", "log_id", "seq"} {
		modified := r
		switch missing {
		case "orn":
			modified.ORN = ""
		case "log_id":
			modified.LogID = ""
		case "seq":
			modified.Sequence = 0
		}
		if _, got := envelope.ParseProof(testfixture.JSON(t, p), modified); got != envelope.ProofInvalid {
			t.Fatal(got)
		}
	}
}

func TestCheckpointCanonicalBody(t *testing.T) {
	f := testfixture.New(t)
	p := testfixture.Proof(t, f, 1, 0)
	r, _ := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
	got, code := envelope.ParseProof(testfixture.JSON(t, p), r)
	if code != "" {
		t.Fatal(code)
	}
	cp := p["checkpoint"].(map[string]any)
	delete(cp, "signature")
	want, err := envelope.Canonicalize(testfixture.JSON(t, cp))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Checkpoint.Body) != string(want) {
		t.Fatal("signed fields changed")
	}
	pretty, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the signature must be rejected even when all signed content remains.
	if _, code := envelope.ParseProof(pretty, r); code != envelope.ProofInvalid {
		t.Fatal(code)
	}
}

func FuzzProof(f *testing.F) {
	fixture := testfixture.New(f)
	p := testfixture.Proof(f, fixture, 1, 0)
	r, _ := envelope.ParseReceipt(testfixture.JSON(f, fixture.Receipt))
	f.Add(testfixture.JSON(f, p))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(_ *testing.T, raw []byte) { _, _ = envelope.ParseProof(raw, r) })
}
