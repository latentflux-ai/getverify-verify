// Package testfixture builds synthetic receipts with throwaway keys for tests.
package testfixture

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gowebpki/jcs"
)

// Fixture holds editable JSON values; it never persists a private key.
type Fixture struct {
	Receipt  map[string]any
	Manifest map[string]any
}

// JSON serializes a test value, failing the test on programmer errors.
func JSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// New creates a signed synthetic receipt and its SPKI key manifest.
func New(t testing.TB, changes ...func(map[string]any)) Fixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(Vectors, "receipt-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seed struct{ Body map[string]any }
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	body := seed.Body
	body["key_id"], body["issued_at"], body["orn"] = "test-key", "2026-10-12T00:00:00Z", "TEST-000001"

	for _, change := range changes {
		change(body)
	}
	canonical, err := jcs.Transform(JSON(t, body))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(canonical)
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return Fixture{
		Receipt:  map[string]any{"body": body, "hash": hex.EncodeToString(hash[:]), "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, canonical))},
		Manifest: map[string]any{"keys": []any{map[string]any{"key_id": "test-key", "algorithm": "Ed25519", "public_key_b64": base64.StdEncoding.EncodeToString(der), "valid_from": "2026-10-01T00:00:00Z", "valid_to": nil}}},
	}
}

// Body returns the editable receipt body.
func (f Fixture) Body() map[string]any { return f.Receipt["body"].(map[string]any) }

// Key returns the editable manifest entry.
func (f Fixture) Key() map[string]any { return f.Manifest["keys"].([]any)[0].(map[string]any) }
