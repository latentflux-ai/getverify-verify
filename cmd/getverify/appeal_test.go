package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/testfixture"
)

func TestAppealCLI(t *testing.T) {
	for _, tc := range []struct{ name, result string }{
		{"overturned", "overturned"}, {"upheld", "upheld"},
		{"auto-closed", "auto_closed"}, {"withdrawn", "upheld"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			root := testfixture.Vectors
			code := run([]string{"receipt", filepath.Join(root, "appeal-"+tc.name+".json"), "--keys", filepath.Join(root, "keys.json"), "--superseded", filepath.Join(root, "receipt-1.json")}, &out, &stderr)
			if code != 0 || stderr.Len() != 0 || !strings.Contains(out.String(), "appeal result of 7Q2K-000001 ("+tc.result+")") || !strings.HasSuffix(out.String(), "VALID\n") {
				t.Fatalf("exit=%d output=%s stderr=%s", code, out.String(), stderr.String())
			}
		})
	}
}
