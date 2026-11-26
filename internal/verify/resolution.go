package verify

import "github.com/latentflux-ai/getverify-verify/internal/envelope"

// WithSuperseded authenticates the target and checks resolution or appeal semantics.
func WithSuperseded(result Result, raw, manifest []byte) Result {
	name := "superseded pending decision matches"
	if result.Receipt.Kind == "appeal" {
		name = "superseded decision matches"
	}
	result.add(name, func() envelope.Code {
		source := result.Receipt
		if source.Kind != "resolution" && source.Kind != "appeal" {
			return envelope.ReceiptInvalid
		}
		pending := Receipt(raw, manifest)
		if code := pending.Code(); code != "" {
			return code
		}
		if !supersededKind(source.Kind, pending.Receipt) {
			return envelope.ReceiptInvalid
		}
		if pending.Receipt.Hash != result.Receipt.Supersedes.Hash {
			return envelope.HashMismatch
		}
		if pending.Receipt.ORN != result.Receipt.Supersedes.ORN {
			return envelope.ReceiptInvalid
		}
		if source.Kind == "appeal" {
			same := source.Outcome == pending.Receipt.Outcome
			if same == (source.Result == "overturned") {
				return envelope.ReceiptInvalid
			}
		}
		return ""
	})
	return result
}

func supersededKind(kind string, target envelope.Receipt) bool {
	if kind == "resolution" {
		return target.Kind == "decision" && target.Outcome == "PENDING"
	}
	return (target.Kind == "decision" || target.Kind == "resolution") && target.Outcome != "PENDING"
}
