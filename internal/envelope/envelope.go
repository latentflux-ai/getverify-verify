// Package envelope isolates the receipt and key-manifest wire formats.
package envelope

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Schema identifies the frozen contract; MaxBodyBytes limits the canonical body.
const (
	Schema       = "getverify.receipt/v1"
	MaxBodyBytes = 4096
)

// Receipt contains validated metadata and the unchanged canonical body.
type Receipt struct {
	Kind       string
	Outcome    string
	Result     string
	Decision   struct{ ORN, Hash string }
	Supersedes struct{ ORN, Hash string }

	Body      []byte
	Hash      string
	Signature string
	KeyID     string
	IssuedAt  time.Time
	Sequence  uint64
	PrevHash  string
	ORN       string
	LogID     string
}

// Key is a validated Ed25519 key and its half-open validity interval.
type Key struct {
	ID        string
	Public    ed25519.PublicKey
	ValidFrom time.Time
	ValidTo   *time.Time
}

// ParseReceipt rejects malformed envelopes before any cryptographic checks.
func ParseReceipt(raw []byte) (Receipt, Code) {
	value, valid := wireValue(raw)
	canonical, err := Canonicalize(raw)
	if err != nil || !valid {
		return Receipt{}, ReceiptInvalid
	}
	outer, ok := object(canonical)
	if !ok {
		return Receipt{}, ReceiptInvalid
	}
	body, ok := object(outer["body"])
	if !ok {
		return Receipt{}, ReceiptInvalid
	}
	schema, schemaOK := text(body, "schema")
	if schemaOK && schema != Schema {
		return Receipt{}, SchemaUnknown
	}
	if !frozenShape.valid(value) {
		return Receipt{}, ReceiptInvalid
	}
	receipt, code := metadata(body)
	if code != "" {
		return Receipt{}, code
	}
	receipt.Body = outer["body"]
	var summary struct {
		Kind, Outcome, Result string
		Decision              struct{ ORN, Hash string }
		Supersedes            json.RawMessage
	}
	if err := json.Unmarshal(receipt.Body, &summary); err != nil {
		return Receipt{}, ReceiptInvalid
	}
	receipt.Kind, receipt.Outcome, receipt.Decision = summary.Kind, summary.Outcome, summary.Decision
	receipt.Result = summary.Result
	if summary.Kind == "resolution" || summary.Kind == "appeal" {
		if err := json.Unmarshal(summary.Supersedes, &receipt.Supersedes); err != nil {
			return Receipt{}, ReceiptInvalid
		}
	}
	receipt.Hash, ok = text(outer, "hash")
	if !ok {
		return Receipt{}, ReceiptInvalid
	}
	receipt.Signature, ok = text(outer, "signature")
	if !ok {
		return Receipt{}, ReceiptInvalid
	}
	return receipt, ""
}

// Metadata timestamps are RFC 3339; sequence is a positive JSON safe
// integer; previous hashes are 32-byte hex. ORN and log ID are required identifiers.
func metadata(body map[string]json.RawMessage) (Receipt, Code) {
	var r Receipt
	schema, schemaOK := text(body, "schema")
	key, keyOK := text(body, "key_id")
	issued, issuedOK := text(body, "issued_at")
	previous, previousOK := text(body, "prev_hash")
	if !schemaOK || !keyOK || !issuedOK || !previousOK {
		return r, ReceiptInvalid
	}
	if schema != Schema {
		return r, SchemaUnknown
	}
	instant, err := time.Parse(time.RFC3339Nano, issued)
	if err != nil {
		return r, ReceiptInvalid
	}
	if err := json.Unmarshal(body["seq"], &r.Sequence); err != nil || r.Sequence == 0 || r.Sequence > 999999 {
		return r, ReceiptInvalid
	}
	if _, ok := DecodeHash(previous); !ok {
		return r, ReceiptInvalid
	}
	orn, ornOK := text(body, "orn")
	logID, logOK := text(body, "log_id")
	if !ornOK || !logOK {
		return r, ReceiptInvalid
	}
	r.KeyID, r.IssuedAt, r.PrevHash, r.ORN, r.LogID = key, instant, previous, orn, logID
	return r, ""
}

// DecodeHash decodes a 32-byte hexadecimal digest.
func DecodeHash(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == 32 && s == strings.ToLower(s)
}

// DecodeSignature decodes an unpadded base64url Ed25519 signature.
// Reject alternate encodings and embedded whitespace.
func DecodeSignature(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil && len(b) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(b) == s
}

// ParseManifest validates all entries, including duplicates and key encodings.
func ParseManifest(raw []byte) ([]Key, Code) {
	canonical, err := canonicalWire(raw)
	if err != nil {
		return nil, ManifestInvalid
	}
	outer, ok := object(canonical)
	if !ok || !exactFields(outer, "keys") {
		return nil, ManifestInvalid
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(outer["keys"], &entries); err != nil || entries == nil {
		return nil, ManifestInvalid
	}
	keys := make([]Key, 0, len(entries))
	seen := make(map[string]bool)
	for _, entry := range entries {
		key, code := parseKey(entry)
		if code != "" || seen[key.ID] {
			return nil, ManifestInvalid
		}
		seen[key.ID] = true
		keys = append(keys, key)
	}
	return keys, ""
}

// Keys use padded standard base64 of SPKI DER, never raw
// key bytes. valid_to must be present; null means no upper bound.
func parseKey(raw []byte) (Key, Code) {
	var key Key
	fields, ok := object(raw)
	if !ok || !exactFields(fields, "key_id", "algorithm", "public_key_b64", "valid_from", "valid_to") {
		return key, ManifestInvalid
	}
	id, idOK := text(fields, "key_id")
	algorithm, algorithmOK := text(fields, "algorithm")
	encoded, encodedOK := text(fields, "public_key_b64")
	from, fromOK := text(fields, "valid_from")
	if !idOK || !algorithmOK || algorithm != "Ed25519" || !encodedOK || !fromOK {
		return key, ManifestInvalid
	}
	public, ok := decodePublicKey(encoded)
	if !ok {
		return key, ManifestInvalid
	}
	start, err := time.Parse(time.RFC3339Nano, from)
	if err != nil {
		return key, ManifestInvalid
	}
	endRaw, present := fields["valid_to"]
	if !present {
		return key, ManifestInvalid
	}
	if string(endRaw) != "null" {
		endText, ok := text(fields, "valid_to")
		if !ok {
			return key, ManifestInvalid
		}
		end, err := time.Parse(time.RFC3339Nano, endText)
		if err != nil || !end.After(start) {
			return key, ManifestInvalid
		}
		key.ValidTo = &end
	}
	key.ID, key.Public, key.ValidFrom = id, public, start
	return key, ""
}

func decodePublicKey(encoded string) (ed25519.PublicKey, bool) {
	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(der) != encoded {
		return nil, false
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, false
	}
	public, ok := parsed.(ed25519.PublicKey)
	return public, ok && len(public) == ed25519.PublicKeySize
}

// SelectKey requires exactly the named key, valid at issuance rather than now.
func SelectKey(keys []Key, id string, issued time.Time) (Key, Code) {
	for _, key := range keys {
		if key.ID != id {
			continue
		}
		if issued.Before(key.ValidFrom) || (key.ValidTo != nil && !issued.Before(*key.ValidTo)) {
			return Key{}, KeyNotValid
		}
		return key, ""
	}
	return Key{}, KeyUnknown
}

// Proof holds a parsed inclusion path and its signed checkpoint.
type Proof struct {
	ORN, LogID          string
	LeafIndex, TreeSize uint64
	LeafHash            []byte
	AuditPath           [][]byte
	Checkpoint          Checkpoint
}

// Checkpoint preserves the canonical signed object, excluding its signature.
type Checkpoint struct {
	Body                    []byte
	LogID, KeyID, Signature string
	TreeSize                uint64
	RootHash                []byte
	IssuedAt                time.Time
}

// ParseProof validates the proof format and binds its metadata to the receipt.
func ParseProof(raw []byte, receipt Receipt) (Proof, Code) {
	var p Proof
	canonical, err := canonicalWire(raw)
	if err != nil {
		return p, ProofInvalid
	}
	fields, ok := object(canonical)
	if !ok || !exactFields(fields, "orn", "log_id", "leaf_index", "tree_size", "leaf_hash", "audit_path", "checkpoint") {
		return p, ProofInvalid
	}
	orn, ornOK := text(fields, "orn")
	logID, logOK := text(fields, "log_id")
	index, indexOK := safeUint(fields["leaf_index"])
	size, sizeOK := safeUint(fields["tree_size"])
	leafText, leafOK := text(fields, "leaf_hash")
	leaf, hashOK := DecodeHash(leafText)
	if !ornOK || !logOK || !indexOK || !sizeOK || size == 0 || index >= size || !leafOK || !hashOK {
		return p, ProofInvalid
	}
	var audit []string
	if err := json.Unmarshal(fields["audit_path"], &audit); err != nil || audit == nil {
		return p, ProofInvalid
	}
	path := make([][]byte, len(audit))
	for i, node := range audit {
		digest, ok := DecodeHash(node)
		if !ok {
			return p, ProofInvalid
		}
		path[i] = digest
	}
	cp, code := parseCheckpoint(fields["checkpoint"])
	if code != "" {
		return p, code
	}
	// seq is one-based, leaf_index is zero-based; every
	// supplied identifier must bind to the receipt and the signed checkpoint.
	if receipt.Sequence == 0 || index != receipt.Sequence-1 || orn != receipt.ORN || logID != receipt.LogID || cp.LogID != logID || cp.TreeSize != size {
		return p, ProofInvalid
	}
	return Proof{ORN: orn, LogID: logID, LeafIndex: index, TreeSize: size, LeafHash: leaf, AuditPath: path, Checkpoint: cp}, ""
}

func parseCheckpoint(raw []byte) (Checkpoint, Code) {
	var cp Checkpoint
	fields, ok := object(raw)
	if !ok || !exactFields(fields, "log_id", "tree_size", "root_hash", "issued_at", "key_id", "signature") {
		return cp, ProofInvalid
	}
	logID, logOK := text(fields, "log_id")
	keyID, keyOK := text(fields, "key_id")
	signature, sigOK := text(fields, "signature")
	issued, timeOK := text(fields, "issued_at")
	rootText, rootOK := text(fields, "root_hash")
	root, hashOK := DecodeHash(rootText)
	size, sizeOK := safeUint(fields["tree_size"])
	if !logOK || !keyOK || !sigOK || !timeOK || !rootOK || !hashOK || !sizeOK || size == 0 {
		return cp, ProofInvalid
	}
	instant, err := time.Parse(time.RFC3339Nano, issued)
	if err != nil {
		return cp, ProofInvalid
	}
	canonical, err := canonicalWithout(fields, "signature")
	if err != nil {
		return cp, ProofInvalid
	}
	return Checkpoint{Body: canonical, LogID: logID, KeyID: keyID, Signature: signature, TreeSize: size, RootHash: root, IssuedAt: instant}, ""
}

// QuoteBundle holds private quote text, never included in rendered results.
// Salt is unpadded base64url; segment is a required nonnegative
// JSON-safe integer, but matching uses commitments rather than this locator.
type QuoteBundle struct {
	Salt  []byte
	Texts []string
}

// ParseBundle validates a supplied quote bundle without disclosing its contents.
func ParseBundle(raw []byte) (QuoteBundle, Code) {
	var bundle QuoteBundle
	canonical, err := canonicalWire(raw)
	if err != nil {
		return bundle, QuoteMismatch
	}
	fields, ok := object(canonical)
	if !ok {
		return bundle, QuoteMismatch
	}
	encoded, ok := text(fields, "salt")
	if !ok {
		return bundle, QuoteMismatch
	}
	salt, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(salt) != encoded {
		return bundle, QuoteMismatch
	}
	quotes, ok := objectArray(fields["quotes"])
	if !ok {
		return bundle, QuoteMismatch
	}
	texts := make([]string, 0, len(quotes))
	for _, quote := range quotes {
		_, segmentOK := safeUint(quote["segment"])
		value, textOK := stringField(quote, "text")
		if !segmentOK || !textOK {
			return bundle, QuoteMismatch
		}
		texts = append(texts, value)
	}
	return QuoteBundle{Salt: salt, Texts: texts}, ""
}

// Commitments reads all signed quote hashes, rejecting malformed evidence.
// Stages and each evidence list must be explicit arrays;
// empty arrays are valid. Every evidence object must contain a 32-byte commit.
func Commitments(body []byte) ([][]byte, Code) {
	fields, ok := object(body)
	if !ok {
		return nil, QuoteMismatch
	}
	stages, ok := objectArray(fields["stages"])
	if !ok {
		return nil, QuoteMismatch
	}
	hashes := [][]byte{}
	for _, stage := range stages {
		evidence, ok := objectArray(stage["evidence"])
		if !ok {
			return nil, QuoteMismatch
		}
		for _, item := range evidence {
			encoded, ok := text(item, "commit")
			if !ok {
				return nil, QuoteMismatch
			}
			hash, ok := DecodeHash(encoded)
			if !ok {
				return nil, QuoteMismatch
			}
			hashes = append(hashes, hash)
		}
	}
	return hashes, ""
}

// CheckLink checks the next entry of an already authenticated log export.
// Sequence starts at 1; genesis links to 64 zeros; every entry
// must carry one common nonempty log_id. Hashes use lowercase hex.
func CheckLink(r Receipt, position uint64, previousHash, logID string) Code {
	if position == 1 {
		previousHash = strings.Repeat("0", 64)
		logID = r.LogID
	}
	if r.Sequence != position || r.LogID == "" || r.LogID != logID || r.PrevHash != previousHash {
		return ChainBroken
	}
	return ""
}
