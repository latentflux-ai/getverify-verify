package verify

import (
	"bytes"
	"crypto"
	"fmt"
	"time"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// Inclusion authenticates the receipt before checking its signed log inclusion.
func Inclusion(raw, manifest, proofJSON []byte) Result {
	result := Receipt(raw, manifest)
	var p envelope.Proof
	var key envelope.Key
	result.add("inclusion proof format and receipt binding", func() envelope.Code {
		var code envelope.Code
		p, code = envelope.ParseProof(proofJSON, result.Receipt)
		return code
	})
	result.add("Merkle root matches checkpoint", func() envelope.Code { return merkleProof(p, result.Receipt.Hash) })
	result.add("checkpoint signing key valid at issue time", func() envelope.Code {
		keys, code := envelope.ParseManifest(manifest)
		if code != "" {
			return code
		}
		key, code = envelope.SelectKey(keys, p.Checkpoint.KeyID, p.Checkpoint.IssuedAt)
		return code
	})
	result.add("checkpoint signature matches", func() envelope.Code {
		signature, ok := envelope.DecodeSignature(p.Checkpoint.Signature)
		if !ok || !envelope.VerifySignature(key.Public, p.Checkpoint.Body, signature) {
			return envelope.CheckpointSignatureInvalid
		}
		return ""
	})
	if result.Code() == "" {
		result.describe("checkpoint signature matches", fmt.Sprintf("checkpoint signature verified; included in checkpoint of %d receipts issued %s", p.TreeSize, p.Checkpoint.IssuedAt.UTC().Format(time.RFC3339)))
	}
	return result
}

func merkleProof(p envelope.Proof, receiptHash string) envelope.Code {
	hash, ok := envelope.DecodeHash(receiptHash)
	if !ok {
		return envelope.ProofInvalid
	}
	hasher := rfc6962.New(crypto.SHA256)
	leaf := hasher.HashLeaf(hash)
	if !bytes.Equal(leaf, p.LeafHash) {
		return envelope.ProofInvalid
	}
	if err := proof.VerifyInclusion(hasher, p.LeafIndex, p.TreeSize, leaf, p.AuditPath, p.Checkpoint.RootHash); err != nil {
		return envelope.ProofInvalid
	}
	return ""
}
