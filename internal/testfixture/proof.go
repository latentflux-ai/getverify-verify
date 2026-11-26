package testfixture

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/gowebpki/jcs"
)

// MerklePath independently implements the RFC 6962 recursive tree definition.
// Inputs are raw receipt hashes; proof nodes run from the leaf toward the root.
func MerklePath(leaves [][]byte, index int) ([]byte, [][]byte) {
	if len(leaves) == 1 {
		hash := sha256.Sum256(append([]byte{0}, leaves[0]...))
		return hash[:], [][]byte{}
	}
	split := 1
	for split*2 < len(leaves) {
		split *= 2
	}
	left, _ := MerklePath(leaves[:split], 0)
	right, _ := MerklePath(leaves[split:], 0)
	hash := sha256.Sum256(append(append([]byte{1}, left...), right...))
	if index < split {
		_, path := MerklePath(leaves[:split], index)
		return hash[:], append(path, right)
	}
	_, path := MerklePath(leaves[split:], index-split)
	return hash[:], append(path, left)
}

// Proof builds a signed checkpoint with a separate throwaway signing key,
// adding its public entry to f.Manifest. Private keys never leave this function.
func Proof(t testing.TB, f Fixture, size, index int, changes ...func(map[string]any)) map[string]any {
	t.Helper()
	leaves := make([][]byte, size)
	for i := range leaves {
		hash := sha256.Sum256([]byte{byte(i)})
		leaves[i] = hash[:]
	}
	hash, err := hex.DecodeString(f.Receipt["hash"].(string))
	if err != nil {
		t.Fatal(err)
	}
	leaves[index] = hash
	root, path := MerklePath(leaves, index)
	leaf := sha256.Sum256(append([]byte{0}, hash...))
	audit := make([]string, len(path))
	for i, node := range path {
		audit[i] = hex.EncodeToString(node)
	}
	checkpoint := map[string]any{"log_id": f.Body()["log_id"], "tree_size": size, "root_hash": hex.EncodeToString(root), "issued_at": "2026-10-13T00:00:00Z", "key_id": "checkpoint-key"}
	for _, change := range changes {
		change(checkpoint)
	}
	canonical, err := jcs.Transform(JSON(t, checkpoint))
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint["signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, canonical))
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := map[string]any{"key_id": "checkpoint-key", "algorithm": "Ed25519", "public_key_b64": base64.StdEncoding.EncodeToString(der), "valid_from": "2026-10-13T00:00:00Z", "valid_to": nil}
	f.Manifest["keys"] = append(f.Manifest["keys"].([]any), key)
	return map[string]any{"orn": f.Body()["orn"], "log_id": f.Body()["log_id"], "leaf_index": index, "tree_size": size, "leaf_hash": hex.EncodeToString(leaf[:]), "audit_path": audit, "checkpoint": checkpoint}
}
