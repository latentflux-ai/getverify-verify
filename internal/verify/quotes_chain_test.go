package verify_test

import (
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
	"github.com/latentflux-ai/getverify-verify/internal/verify"
)

func quoteResult(t *testing.T, f testfixture.Fixture, bundle map[string]any) verify.Result {
	t.Helper()
	return verify.WithQuotes(verify.Receipt(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest)), testfixture.JSON(t, bundle))
}

func TestQuoteCoverage(t *testing.T) {
	for _, texts := range [][]string{nil, {"synthetic quote"}, {"first", "second"}, {"repeated", "repeated"}, {""}, {"你好 café"}} {
		f, bundle := testfixture.Quotes(t, texts...)
		if got := quoteResult(t, f, bundle).Code(); got != "" {
			t.Fatal(got)
		}
	}
	f, bundle := testfixture.Quotes(t, "repeated", "repeated")
	bundle["quotes"] = bundle["quotes"].([]any)[:1]
	result := quoteResult(t, f, bundle)
	if result.Code() != "" || result.Checks[len(result.Checks)-1].Name != "1 of 1 distinct quote commitments match" {
		t.Fatal(result)
	}
	f, bundle = testfixture.Quotes(t, "first", "second")
	quotes := bundle["quotes"].([]any)
	quotes[0], quotes[1] = quotes[1], quotes[0]
	quotes[0].(map[string]any)["segment"] = 900
	if got := quoteResult(t, f, bundle).Code(); got != "" {
		t.Fatal(got)
	}
	bundle["quotes"] = quotes[:1]
	if got := quoteResult(t, f, bundle).Code(); got != envelope.QuoteMismatch {
		t.Fatal(got)
	}
}

func TestQuoteTampering(t *testing.T) {
	cases := []struct {
		name   string
		change func(map[string]any)
	}{
		{"salt", func(b map[string]any) { b["salt"] = "YWx0ZXJlZA" }},
		{"edited text", func(b map[string]any) { b["quotes"].([]any)[0].(map[string]any)["text"] = "different" }},
		{"unknown quote", func(b map[string]any) {
			b["quotes"] = append(b["quotes"].([]any), map[string]any{"segment": 2, "text": "extra"})
		}},
		{"unicode normalization", func(b map[string]any) { b["quotes"].([]any)[0].(map[string]any)["text"] = "cafe\u0301" }},
		{"missing quote", func(b map[string]any) { b["quotes"] = []any{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, bundle := testfixture.Quotes(t, "café")
			tc.change(bundle)
			if got := quoteResult(t, f, bundle).Code(); got != envelope.QuoteMismatch {
				t.Fatal(got)
			}
		})
	}
	f, bundle := testfixture.Quotes(t, "secret synthetic quote")
	f.Receipt["signature"] = strings.Repeat("A", 86)
	result := quoteResult(t, f, bundle)
	if result.Code() != envelope.SignatureInvalid || !result.Checks[len(result.Checks)-1].Skipped {
		t.Fatal(result)
	}
}

func TestQuotesWithInclusion(t *testing.T) {
	f, bundle := testfixture.Quotes(t, "synthetic quote")
	p := testfixture.Proof(t, f, 1, 0)
	result := verify.Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p))
	if got := verify.WithQuotes(result, testfixture.JSON(t, bundle)).Code(); got != "" {
		t.Fatal(got)
	}
	p["log_id"] = "other"
	result = verify.Inclusion(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, f.Manifest), testfixture.JSON(t, p))
	result = verify.WithQuotes(result, testfixture.JSON(t, bundle))
	if result.Code() != envelope.ProofInvalid || !result.Checks[len(result.Checks)-1].Skipped {
		t.Fatal(result)
	}
}

func TestChain(t *testing.T) {
	entries, keys := testfixture.Chain(t, 3)
	var chain verify.Chain
	if chain.Finish() != envelope.ChainBroken {
		t.Fatal("empty chain accepted")
	}
	for i, f := range entries {
		next, result := chain.Append(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, keys))
		if result.Code() != "" || next.Count() != uint64(i+1) || chain.Count() != uint64(i) {
			t.Fatal(result)
		}
		chain = next
	}
	if chain.Finish() != "" {
		t.Fatal(chain.Finish())
	}
}

func TestChainBroken(t *testing.T) {
	cases := []struct {
		name   string
		change func(int, map[string]any)
		want   envelope.Code
	}{
		{"sequence", func(i int, b map[string]any) {
			if i == 1 {
				b["seq"] = 3
			}
		}, envelope.ChainBroken},
		{"previous hash", func(i int, b map[string]any) {
			if i == 1 {
				b["prev_hash"] = strings.Repeat("f", 64)
			}
		}, envelope.ChainBroken},
		{"different log", func(i int, b map[string]any) {
			if i == 1 {
				b["log_id"] = "00000000-0000-4000-8000-000000000002"
			}
		}, envelope.ChainBroken},
		{"missing log", func(i int, b map[string]any) {
			if i == 1 {
				delete(b, "log_id")
			}
		}, envelope.ReceiptInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, keys := testfixture.Chain(t, 3, tc.change)
			var chain verify.Chain
			for i, f := range entries {
				next, result := chain.Append(testfixture.JSON(t, f.Receipt), testfixture.JSON(t, keys))
				if i == 0 {
					if result.Code() != "" {
						t.Fatal(result)
					}
					chain = next
					continue
				}
				if result.Code() != tc.want || next.Count() != chain.Count() {
					t.Fatal(result)
				}
				break
			}
		})
	}
	entries, keys := testfixture.Chain(t, 2)
	var chain verify.Chain
	chain, _ = chain.Append(testfixture.JSON(t, entries[0].Receipt), testfixture.JSON(t, keys))
	if _, r := chain.Append(testfixture.JSON(t, entries[0].Receipt), testfixture.JSON(t, keys)); r.Code() != envelope.ChainBroken {
		t.Fatal("duplicate accepted")
	}
	entries[1].Receipt["signature"] = strings.Repeat("A", 86)
	if _, r := chain.Append(testfixture.JSON(t, entries[1].Receipt), testfixture.JSON(t, keys)); r.Code() != envelope.SignatureInvalid {
		t.Fatal(r)
	}
}
