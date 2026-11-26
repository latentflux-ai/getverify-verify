package testfixture

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Quotes creates synthetic quoted evidence and a matching private bundle.
func Quotes(t testing.TB, texts ...string) (Fixture, map[string]any) {
	t.Helper()
	salt := []byte("synthetic test salt")
	evidence, quotes := []any{}, []any{}
	for i, text := range texts {
		digest := sha256.Sum256(append(append([]byte{}, salt...), []byte(text)...))
		evidence = append(evidence, map[string]any{"commit": hex.EncodeToString(digest[:]), "locator": map[string]any{"kind": "time", "start_ms": i, "end_ms": i + 1}})
		quotes = append(quotes, map[string]any{"segment": i + 100, "text": text})
	}
	f := New(t, func(body map[string]any) {
		body["stages"] = []any{map[string]any{"stage": "conversation", "status": "pass", "reason_codes": []any{}, "evidence": evidence}}
	})
	return f, map[string]any{"salt": base64.RawURLEncoding.EncodeToString(salt), "quotes": quotes}
}

// Chain creates signed entries in one log and a manifest of their throwaway keys.
// Changes run before signing, allowing tests of authentic but inconsistent links.
func Chain(t testing.TB, count int, changes ...func(int, map[string]any)) ([]Fixture, map[string]any) {
	t.Helper()
	entries := make([]Fixture, 0, count)
	keys := []any{}
	previous := strings.Repeat("0", 64)
	for i := 0; i < count; i++ {
		f := New(t, func(body map[string]any) {
			body["key_id"] = fmt.Sprintf("test-key-%d", i)
			body["seq"] = i + 1
			body["prev_hash"] = previous
			for _, change := range changes {
				change(i, body)
			}
		})
		f.Key()["key_id"] = f.Body()["key_id"]
		previous = f.Receipt["hash"].(string)
		entries = append(entries, f)
		keys = append(keys, f.Key())
	}
	return entries, map[string]any{"keys": keys}
}
