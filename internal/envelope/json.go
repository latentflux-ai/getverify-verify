package envelope

import (
	"encoding/json"
	"errors"

	"github.com/gowebpki/jcs"
)

// Canonicalize validates I-JSON and canonicalizes it according to RFC 8785.
// In particular, duplicates and invalid Unicode must not be repaired by json.Unmarshal.
func Canonicalize(raw []byte) ([]byte, error) { return jcs.Transform(raw) }

func object(raw []byte) (map[string]json.RawMessage, bool) {
	var v map[string]json.RawMessage
	err := json.Unmarshal(raw, &v)
	return v, err == nil && v != nil
}

func text(v map[string]json.RawMessage, name string) (string, bool) {
	var s string
	err := json.Unmarshal(v[name], &s)
	return s, err == nil && s != ""
}

func exactFields(fields map[string]json.RawMessage, names ...string) bool {
	if len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	return true
}

// canonicalWithout preserves all fields except the named signature member.
func canonicalWithout(fields map[string]json.RawMessage, omit string) ([]byte, error) {
	delete(fields, omit)
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
}

// safeUint rejects null, negative, fractional and non-JSON-safe integer values.
func safeUint(raw []byte) (uint64, bool) {
	var value uint64
	err := json.Unmarshal(raw, &value)
	return value, err == nil && string(raw) != "null" && value <= 9007199254740991
}

func objectArray(raw []byte) ([]map[string]json.RawMessage, bool) {
	var values []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return nil, false
	}
	for _, v := range values {
		if v == nil {
			return nil, false
		}
	}
	return values, true
}

func stringField(fields map[string]json.RawMessage, name string) (string, bool) {
	var value string
	raw := fields[name]
	err := json.Unmarshal(raw, &value)
	return value, err == nil && string(raw) != "null"
}

// canonicalWire rejects floating-point tokens before JCS can normalize them.
func canonicalWire(raw []byte) ([]byte, error) {
	if _, ok := wireValue(raw); !ok {
		return nil, errors.New("invalid integer-only wire JSON")
	}
	return Canonicalize(raw)
}
