package verify

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestInclusion(t *testing.T) {
	cases := []struct {
		name   string
		change func(map[string]any)
		want   envelope.Code
	}{
		{"valid", func(map[string]any) {}, ""},
		{"orn", func(p map[string]any) { p["orn"] = "other" }, envelope.ProofInvalid},
		{"log", func(p map[string]any) { p["log_id"] = "other" }, envelope.ProofInvalid},
		{"sequence", func(p map[string]any) { p["leaf_index"] = 1 }, envelope.ProofInvalid},
		{"size", func(p map[string]any) { p["tree_size"] = 4 }, envelope.ProofInvalid},
		{"leaf", func(p map[string]any) { p["leaf_hash"] = strings.Repeat("f", 64) }, envelope.ProofInvalid},
		{"truncated", func(p map[string]any) { p["audit_path"] = []string{} }, envelope.ProofInvalid},
		{"extra node", func(p map[string]any) { p["audit_path"] = append(p["audit_path"].([]string), strings.Repeat("0", 64)) }, envelope.ProofInvalid},
		{"checkpoint log", func(p map[string]any) { checkpoint(p)["log_id"] = "other" }, envelope.ProofInvalid},
		{"checkpoint root", func(p map[string]any) { checkpoint(p)["root_hash"] = strings.Repeat("f", 64) }, envelope.ProofInvalid},
		{"checkpoint time", func(p map[string]any) { checkpoint(p)["issued_at"] = "2026-10-13T00:00:01Z" }, envelope.CheckpointSignatureInvalid},
		{"checkpoint signature", func(p map[string]any) { checkpoint(p)["signature"] = "bad" }, envelope.CheckpointSignatureInvalid},
		{"checkpoint key", func(p map[string]any) { checkpoint(p)["key_id"] = "unknown" }, envelope.KeyUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := testfixture.New(t)
			p := testfixture.Proof(t, f, 3, 0)
			tc.change(p)
			got := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p))
			if got.Code() != tc.want {
				t.Fatalf("got %s, want %s", got.Code(), tc.want)
			}
			failed := false
			for _, c := range got.Checks {
				if failed && !c.Skipped {
					t.Fatal("check was not skipped")
				}
				failed = failed || c.Code != ""
			}
		})
	}
}

func checkpoint(p map[string]any) map[string]any { return p["checkpoint"].(map[string]any) }

func TestMerkleAllTreesAndTampering(t *testing.T) {
	for size := 1; size <= 33; size++ {
		for index := 0; index < size; index++ {
			f := testfixture.New(t, func(body map[string]any) { body["seq"] = index + 1 })
			raw := testfixture.Proof(t, f, size, index)
			r, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
			if code != "" {
				t.Fatal(code)
			}
			p, code := envelope.ParseProof(testfixture.JSON(t, raw), r)
			if code != "" {
				t.Fatal(code)
			}
			if got := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, raw)).Code(); got != "" {
				t.Fatalf("size=%d index=%d: %s", size, index, got)
			}
			for _, node := range append(append([][]byte{}, p.AuditPath...), p.Checkpoint.RootHash) {
				for i := range node {
					node[i] ^= 1
					if got := merkleProof(p, r.Hash); got != envelope.ProofInvalid {
						t.Fatalf("size=%d index=%d accepted altered byte", size, index)
					}
					node[i] ^= 1
				}
			}
		}
	}
}

func TestCheckpointKeyWindowAndSignedFields(t *testing.T) {
	for _, end := range []any{nil, "2026-10-13T00:00:00Z"} {
		f := testfixture.New(t)
		p := testfixture.Proof(t, f, 1, 0)
		key := f.Manifest["keys"].([]any)[1].(map[string]any)
		key["valid_from"] = "2026-10-12T00:00:00Z"
		key["valid_to"] = end
		want := envelope.Code("")
		if end != nil {
			want = envelope.KeyNotValid
		}
		if got := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p)).Code(); got != want {
			t.Fatal(got)
		}
	}
	f := testfixture.New(t)
	p := testfixture.Proof(t, f, 1, 0)
	checkpoint(p)["issued_at"] = "2026-10-13T00:00:01Z"
	if got := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p)).Code(); got != envelope.CheckpointSignatureInvalid {
		t.Fatal(got)
	}
	// Replacing the signing key keeps the Merkle proof valid, but fails authentication.
	other := testfixture.New(t).Key()["public_key_b64"]
	f = testfixture.New(t)
	p = testfixture.Proof(t, f, 1, 0)
	f.Manifest["keys"].([]any)[1].(map[string]any)["public_key_b64"] = other
	if got := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p)).Code(); got != envelope.CheckpointSignatureInvalid {
		t.Fatal(got)
	}
}

func TestProofStillAuthenticatesReceipt(t *testing.T) {
	f := testfixture.New(t)
	p := testfixture.Proof(t, f, 1, 0)
	f.Receipt["signature"] = strings.Repeat("A", 86)
	result := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p))
	if result.Code() != envelope.SignatureInvalid {
		t.Fatal(result.Code())
	}
	for _, c := range result.Checks[5:] {
		if !c.Skipped {
			t.Fatal("proof checks must be skipped")
		}
	}
}

func TestHashLeafUsesRawDigest(t *testing.T) {
	f := testfixture.New(t)
	raw := testfixture.Proof(t, f, 1, 0)
	r, _ := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
	p, _ := envelope.ParseProof(testfixture.JSON(t, raw), r)
	hash, _ := hex.DecodeString(r.Hash)
	root, _ := testfixture.MerklePath([][]byte{hash}, 0)
	if hex.EncodeToString(p.LeafHash) != hex.EncodeToString(root) {
		t.Fatal("wrong leaf preimage")
	}
	if got := merkleProof(p, "bad"); got != envelope.ProofInvalid {
		t.Fatal(got)
	}
}

func TestCheckpointMemberOrderDoesNotChangeSignature(t *testing.T) {
	f := testfixture.New(t)
	p := testfixture.Proof(t, f, 1, 0)
	cp := checkpoint(p)
	fields := []string{"tree_size", "signature", "root_hash", "log_id", "key_id", "issued_at"}
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		parts = append(parts, string(testfixture.JSON(t, field))+":"+string(testfixture.JSON(t, cp[field])))
	}
	p["checkpoint"] = json.RawMessage("{ " + strings.Join(parts, ", ") + " }")
	if got := Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p)).Code(); got != "" {
		t.Fatal(got)
	}
}
