package envelope

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The embedded schema is refreshed with mise run schema:verify. Its drift test
// ties this offline validator to the frozen source without a runtime file lookup.
//
//go:embed receipt.schema.json
var receiptSchema []byte

// shape implements only the keywords used by the frozen receipt schema. This is
// not a general JSON Schema implementation; tests reject unsupported keywords.
type shape struct {
	Ref                      string           `json:"$ref"`
	Defs                     map[string]shape `json:"$defs"`
	Type                     string           `json:"type"`
	Const                    any              `json:"const"`
	Enum                     []any            `json:"enum"`
	Properties               map[string]shape `json:"properties"`
	Required                 []string         `json:"required"`
	Additional               *bool            `json:"additionalProperties"`
	Items                    *shape           `json:"items"`
	OneOf                    []shape          `json:"oneOf"`
	AnyOf                    []shape          `json:"anyOf"`
	AllOf                    []shape          `json:"allOf"`
	Not                      *shape           `json:"not"`
	Contains                 *shape           `json:"contains"`
	MinContains, MaxContains *int
	MinItems, MaxItems       *int
	MinLength, MaxLength     *int
	Minimum, Maximum         *int64
	Unique                   bool   `json:"uniqueItems"`
	Pattern                  string `json:"pattern"`
	Format                   string `json:"format"`
}

var frozenShape = func() shape {
	var s shape
	if err := json.Unmarshal(receiptSchema, &s); err != nil {
		panic(err)
	}
	return s
}()

func wireValue(raw []byte) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, false
	}
	var trailing any
	return v, d.Decode(&trailing) == io.EOF && integersOnly(v)
}

func integersOnly(v any) bool {
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		return err == nil && n >= -9007199254740991 && n <= 9007199254740991 && !strings.ContainsAny(string(x), ".eE")
	case []any:
		for _, item := range x {
			if !integersOnly(item) {
				return false
			}
		}
	case map[string]any:
		for _, item := range x {
			if !integersOnly(item) {
				return false
			}
		}
	}
	return true
}

func (s shape) valid(v any) bool {
	if s.Ref != "" {
		return frozenShape.Defs[strings.TrimPrefix(s.Ref, "#/$defs/")].valid(v)
	}
	if s.Const != nil && !reflect.DeepEqual(v, s.Const) {
		return false
	}
	if s.Enum != nil && !oneValue(v, s.Enum) {
		return false
	}
	if s.Not != nil && s.Not.valid(v) {
		return false
	}
	for _, child := range s.AllOf {
		if !child.valid(v) {
			return false
		}
	}
	if s.OneOf != nil && matches(s.OneOf, v) != 1 {
		return false
	}
	if s.AnyOf != nil && matches(s.AnyOf, v) == 0 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		return (s.Type == "" || s.Type == "object") && s.validObject(x)
	case []any:
		return (s.Type == "" || s.Type == "array") && s.validArray(x)
	case string:
		return (s.Type == "" || s.Type == "string") && s.validString(x)
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		return (s.Type == "" || s.Type == "integer") && err == nil && (s.Minimum == nil || n >= *s.Minimum) && (s.Maximum == nil || n <= *s.Maximum)
	case nil:
		return s.Type == "" || s.Type == "null"
	default:
		return s.Type == ""
	}
}

func oneValue(v any, values []any) bool {
	for _, candidate := range values {
		if reflect.DeepEqual(v, candidate) {
			return true
		}
	}
	return false
}

func matches(shapes []shape, v any) int {
	count := 0
	for _, s := range shapes {
		if s.valid(v) {
			count++
		}
	}
	return count
}

func (s shape) validObject(v map[string]any) bool {
	for _, key := range s.Required {
		if _, ok := v[key]; !ok {
			return false
		}
	}
	for key, value := range v {
		child, known := s.Properties[key]
		if !known && s.Additional != nil && !*s.Additional {
			return false
		}
		if known && !child.valid(value) {
			return false
		}
	}
	return true
}

func bounded(n int, lower, upper *int) bool {
	return (lower == nil || n >= *lower) && (upper == nil || n <= *upper)
}

func (s shape) validArray(v []any) bool {
	if !bounded(len(v), s.MinItems, s.MaxItems) {
		return false
	}
	count := 0
	for i, item := range v {
		if s.Items != nil && !s.Items.valid(item) {
			return false
		}
		if s.Unique && oneValue(item, v[:i]) {
			return false
		}
		if s.Contains != nil && s.Contains.valid(item) {
			count++
		}
	}
	return s.Contains == nil || bounded(count, s.MinContains, s.MaxContains)
}

func (s shape) validString(v string) bool {
	if !bounded(utf8.RuneCountInString(v), s.MinLength, s.MaxLength) {
		return false
	}
	if s.Pattern != "" && !regexp.MustCompile(s.Pattern).MatchString(v) {
		return false
	}
	if s.Format == "date-time" {
		_, err := time.Parse(time.RFC3339, v)
		return err == nil
	}
	return true
}
