package testfixture

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/gowebpki/jcs"
)

func TestGeneratedFixture(t *testing.T) {
	f := New(t, func(body map[string]any) { body["note"] = "synthetic fixture" })
	der, err := base64.StdEncoding.DecodeString(f.Key()["public_key_b64"].(string))
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(f.Receipt["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	body, err := jcs.Transform(JSON(t, f.Body()))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(public.(ed25519.PublicKey), body, signature) {
		t.Fatal("fixture signature does not match its body")
	}
}

func TestGeneratedProof(t *testing.T) {
	f := New(t)
	p := Proof(t, f, 3, 0, func(cp map[string]any) { cp["extension"] = "signed" })
	cp := p["checkpoint"].(map[string]any)
	signature, err := base64.RawURLEncoding.DecodeString(cp["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	delete(cp, "signature")
	body, err := jcs.Transform(JSON(t, cp))
	if err != nil {
		t.Fatal(err)
	}
	encoded := f.Manifest["keys"].([]any)[1].(map[string]any)["public_key_b64"].(string)
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(public.(ed25519.PublicKey), body, signature) {
		t.Fatal("checkpoint signature invalid")
	}
	_, path := MerklePath([][]byte{{0}, {1}, {2}}, 2)
	if len(path) != 1 {
		t.Fatal("right border proof invalid")
	}
}

func TestQuoteAndChainFixtures(t *testing.T) {
	f, bundle := Quotes(t, "synthetic quote")
	salt, err := base64.RawURLEncoding.DecodeString(bundle["salt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append(salt, []byte("synthetic quote")...))
	commitment := f.Body()["stages"].([]any)[0].(map[string]any)["evidence"].([]any)[0].(map[string]any)["commit"]
	if commitment != hex.EncodeToString(digest[:]) {
		t.Fatal("wrong quote commitment")
	}
	entries, keys := Chain(t, 2, func(_ int, body map[string]any) { body["log_id"] = "fixture-log" })
	if len(keys["keys"].([]any)) != 2 || entries[1].Body()["prev_hash"] != entries[0].Receipt["hash"] || entries[1].Body()["seq"] != 2 || entries[1].Body()["log_id"] != "fixture-log" {
		t.Fatal("invalid chain fixture")
	}
}
