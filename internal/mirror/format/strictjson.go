package format

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

const maxSafeInteger = uint64(1) << 53

// strictJSONObject parses a flat JSON object strictly: valid UTF-8, no lone
// surrogates, no duplicate keys, UseNumber, exact integers within +/-2^53 (no
// floats/exponents), no trailing tokens. Errors are generic and never echo
// input bytes. The returned map values are json.Number, string, bool, nil,
// []any or map[string]any.
func strictJSONObject(data []byte) (map[string]any, error) {
	if len(data) == 0 {
		return nil, errors.New("empty JSON")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	if err := jcs.CheckSurrogates(data); err != nil {
		return nil, errors.New("invalid UTF-16 surrogate escape")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			_ = tok
			return nil, errors.New("trailing data after JSON value")
		}
		return nil, errors.New("malformed JSON")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("JSON value is not an object")
	}
	return obj, nil
}

func parseStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 8 {
		return nil, errors.New("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("malformed JSON")
	}
	delim, isDelim := tok.(json.Delim)
	if isDelim {
		switch delim {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, errors.New("malformed JSON object")
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("JSON object key is not a string")
				}
				if _, dup := obj[key]; dup {
					return nil, errors.New("duplicate JSON object key")
				}
				val, err := parseStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("malformed JSON object")
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := parseStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("malformed JSON array")
			}
			return arr, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	}
	switch v := tok.(type) {
	case json.Number:
		if err := validateStrictNumber(string(v)); err != nil {
			return nil, err
		}
		return v, nil
	case string, bool, nil:
		return v, nil
	default:
		return nil, errors.New("unexpected JSON token")
	}
}

func validateStrictNumber(s string) error {
	if s == "" {
		return errors.New("empty number")
	}
	if strings.ContainsAny(s, ".eE") {
		return errors.New("non-integer number")
	}
	digits := strings.TrimPrefix(s, "-")
	if digits == "" {
		return errors.New("malformed number")
	}
	// JSON forbids leading zeros except 0; encoding/json rejects them, but
	// keep the check explicit for the canonical byte comparison below.
	if len(digits) > 1 && digits[0] == '0' {
		return errors.New("malformed number")
	}
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || u > maxSafeInteger {
		return errors.New("integer outside +/-2^53")
	}
	return nil
}

// requireExactKeys checks the object has exactly the expected keys, and no
// others. It does not include any attacker-provided key text in errors.
func requireExactKeys(obj map[string]any, want []string, kind error, op string) error {
	if len(obj) != len(want) {
		return newErr(kind, op, "", "missing or unknown field")
	}
	for _, k := range want {
		if _, ok := obj[k]; !ok {
			return newErr(kind, op, k, "missing field")
		}
	}
	return nil
}

func jsonString(obj map[string]any, field string, kind error, op string) (string, error) {
	v, ok := obj[field]
	if !ok {
		return "", newErr(kind, op, field, "missing field")
	}
	s, ok := v.(string)
	if !ok {
		return "", newErr(kind, op, field, "must be a string")
	}
	return s, nil
}

func jsonInt(obj map[string]any, field string, kind error, op string) (int64, error) {
	v, ok := obj[field]
	if !ok {
		return 0, newErr(kind, op, field, "missing field")
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, newErr(kind, op, field, "must be an integer")
	}
	s := string(n)
	if strings.ContainsAny(s, ".eE") || s == "" {
		return 0, newErr(kind, op, field, "must be an integer")
	}
	i, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, newErr(kind, op, field, "integer out of range")
	}
	return i, nil
}
