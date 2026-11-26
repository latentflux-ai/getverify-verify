package envelope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestFrozenSchemaKeywords(t *testing.T) {
	var embedded map[string]any
	if err := json.Unmarshal(receiptSchema, &embedded); err != nil {
		t.Fatal(err)
	}
	checkKeywords(t, embedded)
}

func checkKeywords(t *testing.T, schema map[string]any) {
	t.Helper()
	supported := " $schema $id $comment $ref $defs type const enum properties required additionalProperties items oneOf anyOf allOf not contains minContains maxContains minItems maxItems minLength maxLength minimum maximum uniqueItems pattern format "
	for key, value := range schema {
		if !strings.Contains(supported, " "+key+" ") {
			t.Fatalf("unsupported frozen keyword %s", key)
		}
		switch key {
		case "$defs", "properties":
			for _, child := range value.(map[string]any) {
				checkKeywords(t, child.(map[string]any))
			}
		case "items", "not", "contains":
			checkKeywords(t, value.(map[string]any))
		case "oneOf", "anyOf", "allOf":
			for _, child := range value.([]any) {
				checkKeywords(t, child.(map[string]any))
			}
		case "$ref":
			if _, ok := frozenShape.Defs[strings.TrimPrefix(value.(string), "#/$defs/")]; !ok {
				t.Fatal("unknown schema reference")
			}
		}
	}
}

func TestFrozenStructureBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		change func(map[string]any)
	}{
		{"extra", func(b map[string]any) { b["extra"] = true }},
		{"sequence max", func(b map[string]any) { b["seq"] = 1000000 }},
		{"uppercase hash", func(b map[string]any) { b["prev_hash"] = strings.Repeat("A", 64) }},
		{"calendar", func(b map[string]any) { b["issued_at"] = "2026-02-30T00:00:00Z" }},
		{"fractional time", func(b map[string]any) { b["issued_at"] = "2026-10-12T00:00:00.1Z" }},
		{"offset", func(b map[string]any) { b["issued_at"] = "2026-10-12T00:00:00+00:00" }},
		{"key length", func(b map[string]any) { b["key_id"] = strings.Repeat("a", 41) }},
		{"key newline", func(b map[string]any) { b["key_id"] = "key\n" }},
		{"contract extra", func(b map[string]any) { b["contract"].(map[string]any)["extra"] = true }},
		{"contract version", func(b map[string]any) { b["contract"].(map[string]any)["version"] = 0 }},
		{"duplicate stage", func(b map[string]any) { s := b["stages"].([]any); b["stages"] = append(s, s[0]) }},
		{"empty stages", func(b map[string]any) { b["stages"] = []any{} }},
		{"duplicate reason", func(b map[string]any) { s := b["reason_codes"].([]any); b["reason_codes"] = append(s, s[0]) }},
		{"duplicate producer", func(b map[string]any) { s := b["producers"].([]any); b["producers"] = []any{s[0], s[0]} }},
		{"unknown reason", func(b map[string]any) { b["reason_codes"] = []any{"UNKNOWN"} }},
		{"supersedes", func(b map[string]any) { b["supersedes"] = "invalid" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := schemaFixture(t)
			c.change(f["body"].(map[string]any))
			assertStructure(t, f, false)
		})
	}
	for _, field := range []string{"hash", "signature", "extra"} {
		f := schemaFixture(t)
		f[field] = "invalid"
		assertStructure(t, f, false)
	}
	f := schemaFixture(t)
	f["body"].(map[string]any)["schema"] = "getverify.receipt.v1"
	assertStructure(t, f, false)
	for _, raw := range []string{`{"seq":1.0}`, `{"seq":1e0}`, `{"seq":9223372036854775808}`, `{"seq":9007199254740992}`, `[] []`, `{`, `{"a":[0.5]}`} {
		if _, ok := wireValue([]byte(raw)); ok {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func schemaFixture(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testfixture.Vectors, "receipt-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	assertStructure(t, value, true)
	return value
}

func assertStructure(t *testing.T, value map[string]any, want bool) {
	t.Helper()
	raw := testfixture.JSON(t, value)
	decoded, ok := wireValue(raw)
	if got := ok && frozenShape.valid(decoded); got != want {
		t.Fatalf("structure valid=%v, want %v", got, want)
	}
}
