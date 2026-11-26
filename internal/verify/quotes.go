package verify

import (
	"crypto/sha256"
	"fmt"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
)

// WithQuotes adds full commitment coverage to an existing verification result.
// It skips this check if receipt or proof authentication has already failed.
func WithQuotes(result Result, raw []byte) Result {
	matched := 0
	// Copy the check slice so adding a result cannot mutate a caller's backing array.
	result.Checks = append([]Check(nil), result.Checks...)
	result.add("distinct quote commitments match", func() envelope.Code {
		bundle, code := envelope.ParseBundle(raw)
		if code != "" {
			return code
		}
		hashes, code := envelope.Commitments(result.Receipt.Body)
		if code != "" {
			return code
		}
		expected := make(map[string]bool, len(hashes))
		for _, hash := range hashes {
			expected[string(hash)] = false
		}
		for _, text := range bundle.Texts {
			digest := sha256.Sum256(append(append([]byte{}, bundle.Salt...), []byte(text)...))
			if _, ok := expected[string(digest[:])]; !ok {
				return envelope.QuoteMismatch
			}
			expected[string(digest[:])] = true
		}
		for _, found := range expected {
			if !found {
				return envelope.QuoteMismatch
			}
		}
		matched = len(expected)
		return ""
	})
	if result.Code() == "" {
		result.Checks[len(result.Checks)-1].Name = fmt.Sprintf("%d of %d distinct quote commitments match", matched, matched)
	}
	return result
}
