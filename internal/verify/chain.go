package verify

import "github.com/latentflux-ai/getverify-verify/internal/envelope"

// Chain is immutable verification state; its zero value starts an empty log.
// Only the head is retained, allowing the CLI to stream arbitrarily many entries.
type Chain struct {
	count       uint64
	hash, logID string
}

// Count returns the number of authenticated, linked entries.
func (c Chain) Count() uint64 { return c.count }

// Append authenticates and links one entry, returning a new state on success.
func (c Chain) Append(raw, manifest []byte) (Chain, Result) {
	result := Receipt(raw, manifest)
	result.add("chain sequence, log and previous hash match", func() envelope.Code {
		return envelope.CheckLink(result.Receipt, c.count+1, c.hash, c.logID)
	})
	if result.Code() != "" {
		return c, result
	}
	return Chain{count: c.count + 1, hash: result.Receipt.Hash, logID: result.Receipt.LogID}, result
}

// Finish rejects an empty export rather than declaring it verified.
func (c Chain) Finish() envelope.Code {
	if c.count == 0 {
		return envelope.ChainBroken
	}
	return ""
}
