package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestChainLineLimit(t *testing.T) {
	const limit = 1 << 20
	entries, keys := testfixture.Chain(t, 2)
	manifest := testfixture.JSON(t, keys)
	first := string(testfixture.JSON(t, entries[0].Receipt))
	second := string(testfixture.JSON(t, entries[1].Receipt))
	for _, ending := range []string{"", "\n", "\r\n"} {
		for _, extra := range []int{0, 1} {
			line := second + strings.Repeat(" ", limit-len(second)-len(ending)+extra) + ending
			var out, stderr bytes.Buffer
			got := verifyChainStream(strings.NewReader(first+"\n"+line), manifest, &out, &stderr)
			want := "  [ok] receipt at position 1\n  [ok] receipt at position 2\nVALID: 2 receipts in one chain\n"
			code := 0
			if extra != 0 {
				code = 1
				want = "  [ok] receipt at position 1\n  [FAIL] RECEIPT-INVALID at position 2\nTAMPERED: RECEIPT-INVALID at position 2\n"
			}
			if got != code || out.String() != want || stderr.Len() != 0 {
				t.Fatalf("ending %q extra %d: exit %d stdout %q stderr %q", ending, extra, got, out.String(), stderr.String())
			}
		}
	}
}

type countingSpaces struct{ count int }

func (r *countingSpaces) Read(p []byte) (int, error) {
	// Finite safety stop makes the pre-fix regression fail without exhausting memory.
	if r.count >= 3<<20 {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = ' '
	}
	r.count += len(p)
	return len(p), nil
}

func TestChainStopsReadingOversizedLine(t *testing.T) {
	input := &countingSpaces{}
	var out, stderr bytes.Buffer
	got := verifyChainStream(input, []byte(`{}`), &out, &stderr)
	if got != 1 || input.count > (1<<20)+1 || out.String() != "  [FAIL] RECEIPT-INVALID at position 1\nTAMPERED: RECEIPT-INVALID at position 1\n" || stderr.Len() != 0 {
		t.Fatal(got, input.count, out.String(), stderr.String())
	}
}
