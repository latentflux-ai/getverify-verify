package envelope

import (
	"bytes"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
	"testing"
)

func TestFrozenAuxiliaryShapes(t *testing.T) {
	for _, target := range []string{"manifest", "key", "proof", "checkpoint"} {
		t.Run(target, func(t *testing.T) {
			f := testfixture.New(t)
			p := testfixture.Proof(t, f, 1, 0)
			switch target {
			case "manifest":
				f.Manifest["extra"] = true
			case "key":
				f.Key()["extra"] = true
			case "proof":
				p["extra"] = true
			case "checkpoint":
				p["checkpoint"].(map[string]any)["extra"] = true
			}
			if target == "manifest" || target == "key" {
				if _, code := ParseManifest(testfixture.JSON(t, f.Manifest)); code != ManifestInvalid {
					t.Fatal(code)
				}
			} else {
				r, _ := ParseReceipt(testfixture.JSON(t, f.Receipt))
				if _, code := ParseProof(testfixture.JSON(t, p), r); code != ProofInvalid {
					t.Fatal(code)
				}
			}
		})
	}
}

func TestProofRejectsFloatTokens(t *testing.T) {
	f := testfixture.New(t)
	p := testfixture.Proof(t, f, 1, 0)
	r, _ := ParseReceipt(testfixture.JSON(t, f.Receipt))
	raw := bytes.ReplaceAll(testfixture.JSON(t, p), []byte(`"tree_size":1`), []byte(`"tree_size":1.0`))
	if _, code := ParseProof(raw, r); code != ProofInvalid {
		t.Fatal(code)
	}
}
