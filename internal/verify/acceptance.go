package verify

import "github.com/latentflux-ai/getverify-verify/internal/envelope"

// WithDecision authenticates the optional decision and checks its signed digest.
func WithDecision(result Result, raw, manifest []byte) Result {
	result.add("accepted decision hash matches", func() envelope.Code {
		if result.Receipt.Kind != "acceptance" {
			return envelope.ReceiptInvalid
		}
		decision := Receipt(raw, manifest)
		if code := decision.Code(); code != "" {
			return code
		}
		if decision.Receipt.Kind != "decision" && decision.Receipt.Kind != "resolution" && decision.Receipt.Kind != "appeal" {
			return envelope.ReceiptInvalid
		}
		if decision.Receipt.Hash != result.Receipt.Decision.Hash {
			return envelope.HashMismatch
		}
		return ""
	})
	return result
}
