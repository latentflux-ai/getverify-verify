package envelope

import "crypto/ed25519"

// Code is a stable verification failure; the empty value means success.
type Code string

// Verification failure codes do not include input data.
const (
	ReceiptInvalid             Code = "RECEIPT-INVALID"
	ManifestInvalid            Code = "KEY-MANIFEST-INVALID"
	SchemaUnknown              Code = "SCHEMA-UNKNOWN"
	BodyTooLarge               Code = "BODY-TOO-LARGE"
	HashMismatch               Code = "HASH-MISMATCH"
	KeyUnknown                 Code = "KEY-UNKNOWN"
	KeyNotValid                Code = "KEY-NOT-VALID-AT-ISSUE"
	SignatureInvalid           Code = "SIGNATURE-INVALID"
	ProofInvalid               Code = "PROOF-INVALID"
	CheckpointSignatureInvalid Code = "CHECKPOINT-SIGNATURE-INVALID"
	QuoteMismatch              Code = "QUOTE-MISMATCH"
	ChainBroken                Code = "CHAIN-BROKEN"
)

// VerifySignature checks canonical bytes, not their digest, without panicking
// on malformed public keys supplied by a caller.
func VerifySignature(key ed25519.PublicKey, message, signature []byte) bool {
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, message, signature)
}
