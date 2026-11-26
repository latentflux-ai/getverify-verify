// Package verify performs offline receipt checks without I/O or shared state.
package verify

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
)

// Check reports a completed or skipped verification step.
type Check struct {
	Name    string
	Code    envelope.Code
	Skipped bool
}

// Result preserves check order; only successful verification authenticates metadata.
type Result struct {
	Receipt envelope.Receipt
	Checks  []Check
}

// Code returns the first failure, or the empty value for success.
func (r Result) Code() envelope.Code {
	for _, check := range r.Checks {
		if check.Code != "" {
			return check.Code
		}
	}
	return ""
}

// Receipt checks a receipt against a caller-supplied trusted key manifest.
func Receipt(raw, manifest []byte) Result {
	var receipt envelope.Receipt
	var key envelope.Key
	checks := []struct {
		name string
		run  func() envelope.Code
	}{
		{"receipt format and schema", func() envelope.Code {
			var code envelope.Code
			receipt, code = envelope.ParseReceipt(raw)
			return code
		}},
		{fmt.Sprintf("canonical body within %d bytes", envelope.MaxBodyBytes), func() envelope.Code {
			if len(receipt.Body) > envelope.MaxBodyBytes {
				return envelope.BodyTooLarge
			}
			return ""
		}},
		{"content hash matches", func() envelope.Code {
			got, ok := envelope.DecodeHash(receipt.Hash)
			want := sha256.Sum256(receipt.Body)
			if !ok || !bytes.Equal(got, want[:]) {
				return envelope.HashMismatch
			}
			return ""
		}},
		{"signing key valid at issue time", func() envelope.Code {
			keys, code := envelope.ParseManifest(manifest)
			if code != "" {
				return code
			}
			key, code = envelope.SelectKey(keys, receipt.KeyID, receipt.IssuedAt)
			return code
		}},
		{"signature matches", func() envelope.Code {
			signature, ok := envelope.DecodeSignature(receipt.Signature)
			if !ok || !envelope.VerifySignature(key.Public, receipt.Body, signature) {
				return envelope.SignatureInvalid
			}
			return ""
		}},
	}
	result := Result{}
	for _, step := range checks {
		result.add(step.name, step.run)
	}
	if result.Code() == "" {
		result.describe("signature matches", fmt.Sprintf("signed by key %q (valid from %s)", key.ID, key.ValidFrom.UTC().Format(time.RFC3339)))
	}
	result.Receipt = receipt
	return result
}

func (r *Result) add(name string, run func() envelope.Code) {
	check := Check{Name: name, Skipped: r.Code() != ""}
	if !check.Skipped {
		check.Code = run()
	}
	r.Checks = append(r.Checks, check)
}

// describe adds authenticated details to a named successful check.
func (r *Result) describe(name, detail string) {
	for i := range r.Checks {
		if r.Checks[i].Name == name && r.Checks[i].Code == "" && !r.Checks[i].Skipped {
			r.Checks[i].Name = detail
			return
		}
	}
}
