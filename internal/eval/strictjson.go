package eval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

const maxJSONDepth = 64

// parseStrictJSON parses exactly one JSON value with no duplicate object keys,
// no trailing data, no floats and only integers inside +/-2^53. It also
// rejects invalid UTF-8 and unpaired UTF-16 surrogate escapes.
func parseStrictJSON(data []byte, limit int) (any, error) {
	return parseStrictJSONMode(data, limit, false)
}

// parseStrictJSONAllowDecimals is the same strict reader, but keeps JSON
// decimal number tokens as json.Number for schema fields that explicitly
// accept decimals (baseline budgets). Integer fields still reject them.
func parseStrictJSONAllowDecimals(data []byte, limit int) (any, error) {
	return parseStrictJSONMode(data, limit, true)
}

func parseStrictJSONMode(data []byte, limit int, allowDecimals bool) (any, error) {
	if len(data) == 0 {
		return nil, errors.New("empty JSON")
	}
	if limit > 0 && len(data) > limit {
		return nil, fmt.Errorf("JSON is %d bytes, over the %d byte limit", len(data), limit)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("JSON is not valid UTF-8")
	}
	if err := jcs.CheckSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseStrictValue(dec, 0, allowDecimals)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing token %v after JSON value", tok)
		}
		return nil, fmt.Errorf("trailing data after JSON value: %w", err)
	}
	return v, nil
}

func parseStrictValue(dec *json.Decoder, depth int, allowDecimals bool) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nesting is too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case nil:
		return nil, nil
	case bool, string:
		return v, nil
	case json.Number:
		s := string(v)
		if len(s) == 0 {
			return nil, errors.New("empty JSON number")
		}
		if allowDecimals {
			if !validDecimalNumberToken(s) {
				return nil, fmt.Errorf("JSON number %q is not an integer or plain decimal", s)
			}
			return v, nil
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c == '-' || (c >= '0' && c <= '9')) {
				return nil, fmt.Errorf("JSON number %q must be an integer", s)
			}
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n > 1<<53 || n < -(1<<53) {
			return nil, fmt.Errorf("JSON integer %q is outside +/-2^53", s)
		}
		return v, nil
	case json.Delim:
		switch v {
		case '[':
			arr := []any{}
			for dec.More() {
				item, err := parseStrictValue(dec, depth+1, allowDecimals)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, errors.New("malformed JSON array")
			}
			return arr, nil
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("JSON object key must be a string")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate JSON field %q", key)
				}
				val, err := parseStrictValue(dec, depth+1, allowDecimals)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim('}') {
				return nil, errors.New("malformed JSON object")
			}
			return obj, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	default:
		return nil, fmt.Errorf("unexpected JSON token %T", tok)
	}
}

// validDecimalNumberToken accepts an optionally negative integer or decimal
// with 1..6 fractional digits and no exponent, matching Decimal.
func validDecimalNumberToken(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		i++
	}
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start {
		return false
	}
	if i == len(s) {
		return true
	}
	if s[i] != '.' {
		return false
	}
	i++
	fracStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i == len(s) && i-fracStart >= 1 && i-fracStart <= 6
}

func parseStrictObject(data []byte, limit int, what string) (map[string]any, error) {
	v, err := parseStrictJSON(data, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: must be a JSON object", what)
	}
	return obj, nil
}

func parseStrictObjectAllowDecimals(data []byte, limit int, what string) (map[string]any, error) {
	v, err := parseStrictJSONAllowDecimals(data, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: must be a JSON object", what)
	}
	return obj, nil
}

// exactKeys rejects missing and unknown fields.
func exactKeys(obj map[string]any, keys ...string) error {
	if len(obj) != len(keys) {
		return fmt.Errorf("has %d fields, want exactly %d", len(obj), len(keys))
	}
	for _, key := range keys {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("missing field %q", key)
		}
	}
	return nil
}

// allowedKeys rejects unknown fields, and optionally requires fields.
func allowedKeys(obj map[string]any, what string, required []string, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		set[key] = true
	}
	for key := range obj {
		if !set[key] {
			return fmt.Errorf("%s: unknown field %q", what, key)
		}
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("%s: missing field %q", what, key)
		}
	}
	return nil
}

func stringField(obj map[string]any, key string, maxLen int) (string, error) {
	v, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("missing field %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a JSON string", key)
	}
	if maxLen > 0 && len(s) > maxLen {
		return "", fmt.Errorf("field %q is %d bytes, over the %d byte limit", key, len(s), maxLen)
	}
	return s, nil
}

func optStringField(obj map[string]any, key string, maxLen int) (string, bool, error) {
	if _, ok := obj[key]; !ok {
		return "", false, nil
	}
	s, err := stringField(obj, key, maxLen)
	return s, true, err
}

func boolField(obj map[string]any, key string) (bool, error) {
	v, ok := obj[key]
	if !ok {
		return false, fmt.Errorf("missing field %q", key)
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("field %q must be a JSON boolean", key)
	}
	return b, nil
}

func intField(obj map[string]any, key string) (int64, error) {
	v, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("missing field %q", key)
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("field %q must be a JSON integer", key)
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("field %q must be a JSON integer", key)
	}
	return i, nil
}

func arrayField(obj map[string]any, key string) ([]any, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be a JSON array", key)
	}
	return arr, nil
}

func objectField(obj map[string]any, key string) (map[string]any, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	sub, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be a JSON object", key)
	}
	return sub, nil
}

func checkNoNUL(what, value string) error {
	for i := 0; i < len(value); i++ {
		if value[i] == 0 {
			return fmt.Errorf("%s contains NUL", what)
		}
	}
	return nil
}
