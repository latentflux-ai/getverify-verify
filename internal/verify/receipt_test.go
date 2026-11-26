package verify_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
	"github.com/latentflux-ai/getverify-verify/internal/verify"
)

func TestReceiptTampering(t *testing.T) {
	cases := []struct {
		name   string
		change func(testfixture.Fixture)
		want   envelope.Code
	}{
		{"valid", func(testfixture.Fixture) {}, ""},
		{"schema", func(f testfixture.Fixture) { f.Body()["schema"] = "unknown" }, envelope.SchemaUnknown},
		{"body type", func(f testfixture.Fixture) { f.Receipt["body"] = []any{} }, envelope.ReceiptInvalid},
		{"body size", func(f testfixture.Fixture) { f.Body()["extra"] = strings.Repeat("x", 4096) }, envelope.ReceiptInvalid},
		{"hash", func(f testfixture.Fixture) { f.Receipt["hash"] = strings.Repeat("f", 64) }, envelope.HashMismatch},
		{"signature", func(f testfixture.Fixture) { f.Receipt["signature"] = strings.Repeat("A", 86) }, envelope.SignatureInvalid},
		{"unknown key", func(f testfixture.Fixture) { f.Key()["key_id"] = "other" }, envelope.KeyUnknown},
		{"wrong key", func(f testfixture.Fixture) { f.Key()["public_key_b64"] = testfixture.New(t).Key()["public_key_b64"] }, envelope.SignatureInvalid},
		{"not yet valid", func(f testfixture.Fixture) { f.Key()["valid_from"] = "2026-10-13T00:00:00Z" }, envelope.KeyNotValid},
		{"valid from inclusive", func(f testfixture.Fixture) { f.Key()["valid_from"] = f.Body()["issued_at"] }, ""},
		{"valid to exclusive", func(f testfixture.Fixture) { f.Key()["valid_to"] = f.Body()["issued_at"] }, envelope.KeyNotValid},
		{"valid before end", func(f testfixture.Fixture) { f.Key()["valid_to"] = "2026-10-12T00:00:01Z" }, ""},
		{"bad algorithm", func(f testfixture.Fixture) { f.Key()["algorithm"] = "RSA" }, envelope.ManifestInvalid},
		{"bad SPKI", func(f testfixture.Fixture) { f.Key()["public_key_b64"] = "bad" }, envelope.ManifestInvalid},
		{"duplicate key", func(f testfixture.Fixture) { f.Manifest["keys"] = []any{f.Key(), f.Key()} }, envelope.ManifestInvalid},
		{"invalid window", func(f testfixture.Fixture) { f.Key()["valid_to"] = "2026-09-01T00:00:00Z" }, envelope.ManifestInvalid},
		{"invalid time", func(f testfixture.Fixture) { f.Body()["issued_at"] = "yesterday" }, envelope.ReceiptInvalid},
		{"invalid seq", func(f testfixture.Fixture) { f.Body()["seq"] = 0 }, envelope.ReceiptInvalid},
		{"unsafe seq", func(f testfixture.Fixture) { f.Body()["seq"] = uint64(9007199254740993) }, envelope.ReceiptInvalid},
		{"invalid prev hash", func(f testfixture.Fixture) { f.Body()["prev_hash"] = "bad" }, envelope.ReceiptInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := testfixture.New(t)
			tc.change(f)
			result := verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest))
			if result.Code() != tc.want {
				t.Fatalf("code = %s, want %s", result.Code(), tc.want)
			}
			failed := false
			for _, check := range result.Checks {
				if failed && !check.Skipped {
					t.Fatal("later check was not skipped")
				}
				failed = failed || check.Code != ""
			}
		})
	}
}

func TestRequiredFields(t *testing.T) {
	for _, field := range []string{"schema", "key_id", "issued_at", "seq", "prev_hash"} {
		t.Run(field, func(t *testing.T) {
			f := testfixture.New(t)
			delete(f.Body(), field)
			if got := verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest)).Code(); got != envelope.ReceiptInvalid {
				t.Fatal(got)
			}
		})
	}
	for _, field := range []string{"body", "hash", "signature"} {
		t.Run(field, func(t *testing.T) {
			f := testfixture.New(t)
			delete(f.Receipt, field)
			if got := verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest)).Code(); got != envelope.ReceiptInvalid {
				t.Fatal(got)
			}
		})
	}
	for _, field := range []string{"key_id", "algorithm", "public_key_b64", "valid_from", "valid_to"} {
		t.Run(field, func(t *testing.T) {
			f := testfixture.New(t)
			delete(f.Key(), field)
			if got := verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest)).Code(); got != envelope.ManifestInvalid {
				t.Fatal(got)
			}
		})
	}
}

func TestJSONBoundaries(t *testing.T) {
	f := testfixture.New(t)
	keys := testfixture.JSON(t, f.Manifest)
	for _, raw := range []string{`null`, `[]`, `{}`, `{"body":{},"body":{}}`, `{"body":{"schema":"\ud800"}}`, string([]byte{'"', 0xff, '"'}), string(testfixture.JSON(t, f.Receipt)) + `{}`} {
		if got := verify.Receipt([]byte(raw), keys).Code(); got != envelope.ReceiptInvalid {
			t.Fatalf("%q: %s", raw, got)
		}
	}
	pretty, err := json.MarshalIndent(f.Receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got := verify.Receipt(pretty, keys).Code(); got != "" {
		t.Fatal(got)
	}
	// Reverse member order without resigning: canonical content is unchanged.
	reorderedBody := string(testfixture.JSON(t, f.Body()))
	raw := `{"signature":` + string(testfixture.JSON(t, f.Receipt["signature"])) + `,"hash":` + string(testfixture.JSON(t, f.Receipt["hash"])) + `,"body":` + reorderedBody + `}`
	if got := verify.Receipt([]byte(raw), keys).Code(); got != "" {
		t.Fatal(got)
	}
}

func FuzzReceipt(f *testing.F) {
	fixture := testfixture.New(f)
	keys := testfixture.JSON(f, fixture.Manifest)
	f.Add(testfixture.JSON(f, fixture.Receipt))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"body":null}`))
	f.Fuzz(func(_ *testing.T, raw []byte) { _ = verify.Receipt(raw, keys) })
}

func TestCanonicalSizeBoundary(t *testing.T) {
	f := testfixture.New(t)
	body, err := envelope.Canonicalize(testfixture.JSON(t, f.Body()))
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{4096, 4097} {
		fixture := testfixture.New(t, func(body map[string]any) {
			producer := map[string]any{"role": "stt", "name": "a", "model": "a", "served_model": "a", "prompt_sha256": strings.Repeat("0", 64), "runs": 1}
			body["producers"] = []any{producer}
			stage := body["stages"].([]any)[0].(map[string]any)
			item := stage["evidence"].([]any)[0]
			stage["evidence"] = []any{}
			for {
				evidence := stage["evidence"].([]any)
				stage["evidence"] = append(evidence, item)
				if len(bodyBytes(t, body)) > size {
					stage["evidence"] = evidence
					break
				}
				if len(evidence)+1 == 12 {
					stage = map[string]any{"stage": "identity", "status": "pass", "reason_codes": []any{}, "evidence": []any{}}
					body["stages"] = append(body["stages"].([]any), stage)
				}
			}
			remaining := size - len(bodyBytes(t, body))
			first := min(remaining, 127)
			producer["model"] = strings.Repeat("a", 1+first)
			producer["served_model"] = strings.Repeat("a", 1+remaining-first)
		})
		raw := testfixture.JSON(t, fixture.Receipt)
		parsed, code := envelope.ParseReceipt(raw)
		if code != "" || len(parsed.Body) != size {
			t.Fatalf("body length %d, code %s (baseline %d)", len(parsed.Body), code, len(body))
		}
		result := verify.Receipt(raw, testfixture.JSON(t, fixture.Manifest))
		want := envelope.Code("")
		if size > 4096 {
			want = envelope.BodyTooLarge
		}
		if result.Code() != want {
			t.Fatal(result.Code())
		}
	}
}

func bodyBytes(t *testing.T, body map[string]any) []byte {
	t.Helper()
	b, err := envelope.Canonicalize(testfixture.JSON(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSignatureMustCoverBodyNotHash(t *testing.T) {
	f := testfixture.New(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := hex.DecodeString(f.Receipt["hash"].(string))
	if err != nil {
		t.Fatal(err)
	}
	f.Key()["public_key_b64"] = base64.StdEncoding.EncodeToString(der)
	f.Receipt["signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, hash))
	if got := verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest)).Code(); got != envelope.SignatureInvalid {
		t.Fatal(got)
	}
}

func TestEveryMetadataEditBreaksHash(t *testing.T) {
	for field, value := range map[string]any{"key_id": "other-key", "issued_at": "2026-10-12T00:00:01Z", "seq": 2, "prev_hash": strings.Repeat("f", 64), "orn": "TEST-000002", "log_id": "00000000-0000-4000-8000-000000000002"} {
		f := testfixture.New(t)
		f.Body()[field] = value
		if got := verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest)).Code(); got != envelope.HashMismatch {
			t.Fatalf("%s: %s", field, got)
		}
	}
}
