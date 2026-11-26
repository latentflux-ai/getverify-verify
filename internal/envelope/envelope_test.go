package envelope_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestParseReceipt(t *testing.T) {
	f := testfixture.New(t)
	receipt, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
	if code != "" || receipt.Sequence != 1 || receipt.ORN != "TEST-000001" {
		t.Fatalf("receipt: %+v code: %s", receipt, code)
	}
	for _, field := range []string{"schema", "key_id", "issued_at", "seq", "prev_hash", "orn", "log_id"} {
		for _, value := range []any{nil, []any{}, false, ""} {
			t.Run(field, func(t *testing.T) {
				f := testfixture.New(t)
				f.Body()[field] = value
				if _, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt)); code != envelope.ReceiptInvalid {
					t.Fatal(code)
				}
			})
		}
	}
	for _, raw := range []string{`null`, `[]`, `{}`, `{"body":{},"body":{}}`, `{"body":[]}`, `{"body":null}`} {
		if _, code := envelope.ParseReceipt([]byte(raw)); code != envelope.ReceiptInvalid {
			t.Fatal(code)
		}
	}
	f.Body()["schema"] = "unknown"
	if _, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt)); code != envelope.SchemaUnknown {
		t.Fatal(code)
	}
	for _, field := range []string{"issued_at", "prev_hash"} {
		f := testfixture.New(t)
		f.Body()[field] = "bad"
		if _, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt)); code != envelope.ReceiptInvalid {
			t.Fatal(code)
		}
	}
	for _, field := range []string{"hash", "signature"} {
		f := testfixture.New(t)
		delete(f.Receipt, field)
		if _, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt)); code != envelope.ReceiptInvalid {
			t.Fatal(code)
		}
	}
	f = testfixture.New(t)
	delete(f.Body(), "orn")
	delete(f.Body(), "log_id")
	if _, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt)); code != envelope.ReceiptInvalid {
		t.Fatal(code)
	}
}

func TestManifest(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{}`, `{"keys":null}`, `{"keys":{}}`, `{"keys":[null]}`, `{"keys":[{}]}`, `{"keys":[],"keys":[]}`} {
		if _, code := envelope.ParseManifest([]byte(raw)); code != envelope.ManifestInvalid {
			t.Fatal(code)
		}
	}
	cases := []struct {
		field string
		value any
	}{
		{"algorithm", "RSA"}, {"public_key_b64", "bad"}, {"public_key_b64", base64.StdEncoding.EncodeToString([]byte("not DER"))},
		{"valid_from", "bad"}, {"valid_to", "bad"}, {"valid_to", "2026-09-01T00:00:00Z"}, {"valid_to", true},
	}
	for _, c := range cases {
		t.Run(c.field, func(t *testing.T) {
			f := testfixture.New(t)
			f.Key()[c.field] = c.value
			if _, code := envelope.ParseManifest(testfixture.JSON(t, f.Manifest)); code != envelope.ManifestInvalid {
				t.Fatal(code)
			}
		})
	}
	f := testfixture.New(t)
	f.Manifest["keys"] = []any{f.Key(), f.Key()}
	if _, code := envelope.ParseManifest(testfixture.JSON(t, f.Manifest)); code != envelope.ManifestInvalid {
		t.Fatal(code)
	}
	f = testfixture.New(t)
	delete(f.Key(), "valid_to")
	if _, code := envelope.ParseManifest(testfixture.JSON(t, f.Manifest)); code != envelope.ManifestInvalid {
		t.Fatal(code)
	}
	// Valid DER of a different key type must still be rejected.
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(other.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	f = testfixture.New(t)
	f.Key()["public_key_b64"] = base64.StdEncoding.EncodeToString(der)
	if _, code := envelope.ParseManifest(testfixture.JSON(t, f.Manifest)); code != envelope.ManifestInvalid {
		t.Fatal(code)
	}
}

func TestKeySelectionAndEncodings(t *testing.T) {
	f := testfixture.New(t)
	r, code := envelope.ParseReceipt(testfixture.JSON(t, f.Receipt))
	if code != "" {
		t.Fatal(code)
	}
	for _, end := range []any{nil, "2026-10-12T00:00:00Z", "2026-10-13T00:00:00Z"} {
		f.Key()["valid_to"] = end
		keys, code := envelope.ParseManifest(testfixture.JSON(t, f.Manifest))
		if code != "" {
			t.Fatal(code)
		}
		_, got := envelope.SelectKey(keys, r.KeyID, r.IssuedAt)
		want := envelope.Code("")
		if end == "2026-10-12T00:00:00Z" {
			want = envelope.KeyNotValid
		}
		if got != want {
			t.Fatal(got)
		}
		if _, got := envelope.SelectKey(keys, "missing", r.IssuedAt); got != envelope.KeyUnknown {
			t.Fatal(got)
		}
		if _, got := envelope.SelectKey(keys, r.KeyID, keys[0].ValidFrom.Add(-1)); got != envelope.KeyNotValid {
			t.Fatal(got)
		}
	}
	signature, ok := envelope.DecodeSignature(r.Signature)
	if !ok || len(signature) != 64 {
		t.Fatal("valid signature encoding rejected")
	}
	for _, value := range []string{"bad", r.Signature + "=", r.Signature + "\n"} {
		if _, ok := envelope.DecodeSignature(value); ok {
			t.Fatal("invalid signature encoding accepted")
		}
	}
	if _, ok := envelope.DecodeHash(strings.Repeat("0", 64)); !ok {
		t.Fatal("valid hash rejected")
	}
	if _, ok := envelope.DecodeHash("bad"); ok {
		t.Fatal("invalid hash accepted")
	}
}
