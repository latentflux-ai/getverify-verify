package envelope_test

import (
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestBundleParser(t *testing.T) {
	_, bundle := testfixture.Quotes(t, "", "synthetic quote")
	parsed, code := envelope.ParseBundle(testfixture.JSON(t, bundle))
	if code != "" || len(parsed.Texts) != 2 || parsed.Texts[0] != "" {
		t.Fatal(code, parsed)
	}
	for _, raw := range []string{`null`, `[]`, `{}`, `{"salt":"YQ","salt":"Yg","quotes":[]}`, `{"salt":"YQ","quotes":[{"segment":0,"text":"\ud800"}]}`} {
		if _, got := envelope.ParseBundle([]byte(raw)); got != envelope.QuoteMismatch {
			t.Fatal(got)
		}
	}
	for _, field := range []string{"salt", "quotes", "segment", "text"} {
		for _, value := range []any{nil, true, map[string]any{}, -1} {
			_, b := testfixture.Quotes(t, "synthetic quote")
			target := b
			if field == "segment" || field == "text" {
				target = b["quotes"].([]any)[0].(map[string]any)
			}
			target[field] = value
			if _, got := envelope.ParseBundle(testfixture.JSON(t, b)); got != envelope.QuoteMismatch {
				t.Fatalf("%s %v got %s", field, value, got)
			}
			delete(target, field)
			if _, got := envelope.ParseBundle(testfixture.JSON(t, b)); got != envelope.QuoteMismatch {
				t.Fatalf("missing %s got %s", field, got)
			}
		}
	}
	for _, salt := range []string{"", "YQ==", "YQ\n", "invalid!"} {
		_, b := testfixture.Quotes(t)
		b["salt"] = salt
		if _, code := envelope.ParseBundle(testfixture.JSON(t, b)); code != envelope.QuoteMismatch {
			t.Fatal(code)
		}
	}
	_, bundle = testfixture.Quotes(t)
	bundle["quotes"] = []any{nil}
	if _, code := envelope.ParseBundle(testfixture.JSON(t, bundle)); code != envelope.QuoteMismatch {
		t.Fatal(code)
	}
}

func TestCommitmentStructure(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"stages":null}`, `{"stages":[null]}`, `{"stages":[{}]}`, `{"stages":[{"evidence":null}]}`, `{"stages":[{"evidence":[{}]}]}`, `{"stages":[{"evidence":[{"commit":"bad"}]}]}`} {
		if _, got := envelope.Commitments([]byte(raw)); got != envelope.QuoteMismatch {
			t.Fatalf("%s: %s", raw, got)
		}
	}
	for _, raw := range []string{`{"stages":[]}`, `{"stages":[{"evidence":[]}]}`} {
		hashes, code := envelope.Commitments([]byte(raw))
		if code != "" || len(hashes) != 0 {
			t.Fatal(code)
		}
	}
	f, _ := testfixture.Quotes(t, "synthetic quote")
	hashes, code := envelope.Commitments(testfixture.JSON(t, f.Body()))
	if code != "" || len(hashes) != 1 {
		t.Fatal(code)
	}
}

func TestLogLinkPolicy(t *testing.T) {
	r := envelope.Receipt{Sequence: 1, LogID: "00000000-0000-4000-8000-000000000001", PrevHash: strings.Repeat("0", 64)}
	if envelope.CheckLink(r, 1, "", "") != "" {
		t.Fatal("genesis failed")
	}
	for _, bad := range []envelope.Receipt{
		{Sequence: 1, LogID: "00000000-0000-4000-8000-000000000001", PrevHash: strings.Repeat("a", 64)},
		{Sequence: 1, PrevHash: strings.Repeat("0", 64)},
		{Sequence: 2, LogID: "other", PrevHash: strings.Repeat("a", 64)},
	} {
		if envelope.CheckLink(bad, 1, "", "") != envelope.ChainBroken {
			t.Fatal("invalid genesis passed")
		}
	}
	r.Sequence = 2
	r.PrevHash = strings.Repeat("a", 64)
	if envelope.CheckLink(r, 2, strings.Repeat("a", 64), "00000000-0000-4000-8000-000000000001") != "" {
		t.Fatal("matching lowercase hash rejected")
	}
	if envelope.CheckLink(r, 2, strings.Repeat("a", 64), "other") != envelope.ChainBroken {
		t.Fatal("different log passed")
	}
}

func FuzzBundle(f *testing.F) {
	_, bundle := testfixture.Quotes(f, "synthetic quote")
	f.Add(testfixture.JSON(f, bundle))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"quotes":[]}`))
	f.Fuzz(func(_ *testing.T, raw []byte) { _, _ = envelope.ParseBundle(raw) })
}
