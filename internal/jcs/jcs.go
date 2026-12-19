// Package jcs implements the subset of RFC 8785 JSON Canonicalization Scheme
// used by Merge Checkers: objects, arrays, strings, booleans, null and
// integers within +/-2^53. Floats are rejected rather than formatted.
package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxSafeInteger = uint64(1) << 53

var (
	errFloat         = errors.New("jcs: non-integer number")
	errOutOfRange    = errors.New("jcs: integer outside +/-2^53")
	errInvalidUTF8   = errors.New("jcs: invalid UTF-8 string")
	errLoneSurrogate = errors.New("jcs: lone UTF-16 surrogate escape")
)

// Marshal canonicalizes the JSON encoding of v. Struct fields follow their
// encoding/json tags; map keys are sorted by UTF-16 code units. Invalid UTF-8
// strings and map keys are rejected rather than replaced with U+FFFD, which
// would make distinct Go values hash the same.
func Marshal(v any) ([]byte, error) {
	if err := rejectFloats(reflect.ValueOf(v), 0); err != nil {
		return nil, err
	}
	if err := rejectInvalidUTF8(reflect.ValueOf(v), 0); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
}

func rejectInvalidUTF8(v reflect.Value, depth int) error {
	if !v.IsValid() || depth > 64 {
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return errInvalidUTF8
		}
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return rejectInvalidUTF8(v.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if err := rejectInvalidUTF8(v.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if iter.Key().Kind() == reflect.String && !utf8.ValidString(iter.Key().String()) {
				return errInvalidUTF8
			}
			if err := rejectInvalidUTF8(iter.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			field := t.Field(i)
			if !field.IsExported() || field.Tag.Get("json") == "-" {
				continue
			}
			if err := rejectInvalidUTF8(v.Field(i), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func rejectFloats(v reflect.Value, depth int) error {
	if !v.IsValid() || depth > 64 {
		return nil
	}
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		return errFloat
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return rejectFloats(v.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if err := rejectFloats(v.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if err := rejectFloats(iter.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			if !t.Field(i).IsExported() {
				continue
			}
			if err := rejectFloats(v.Field(i), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// Canonicalize rewrites one JSON value as RFC 8785 canonical JSON. The value
// may contain only the subset supported by this package.
func Canonicalize(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errInvalidUTF8
	}
	if err := CheckSurrogates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("jcs: trailing data after JSON value")
		}
		return nil, err
	}
	return marshalValue(v)
}

// CheckSurrogates refuses unpaired UTF-16 surrogate escapes in JSON strings.
// encoding/json silently replaces them with U+FFFD, which would let distinct
// inputs canonicalize to the same bytes.
func CheckSurrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			i++
			continue
		}
		switch c {
		case '"':
			inString = false
			i++
		case '\\':
			if i+1 >= len(data) {
				return errors.New("jcs: truncated string escape")
			}
			if data[i+1] != 'u' {
				i += 2
				continue
			}
			if i+6 > len(data) {
				return errors.New("jcs: truncated unicode escape")
			}
			u, ok := parseHex4(data[i+2 : i+6])
			if !ok {
				return errors.New("jcs: invalid unicode escape")
			}
			switch {
			case u >= 0xD800 && u <= 0xDBFF:
				if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
					return errLoneSurrogate
				}
				lo, ok := parseHex4(data[i+8 : i+12])
				if !ok {
					return errors.New("jcs: invalid unicode escape")
				}
				if lo < 0xDC00 || lo > 0xDFFF {
					return errLoneSurrogate
				}
				i += 12
			case u >= 0xDC00 && u <= 0xDFFF:
				return errLoneSurrogate
			default:
				i += 6
			}
		default:
			i++
		}
	}
	return nil
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b {
		var nibble uint16
		switch {
		case c >= '0' && c <= '9':
			nibble = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nibble = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nibble = uint16(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | nibble
	}
	return v, true
}

func marshalValue(v any) ([]byte, error) {
	switch typed := v.(type) {
	case nil:
		return []byte("null"), nil
	case bool:
		if typed {
			return []byte("true"), nil
		}
		return []byte("false"), nil
	case string:
		return marshalString(typed)
	case json.Number:
		return marshalNumber(typed)
	case []any:
		out := make([]byte, 0, 2+len(typed)*8)
		out = append(out, '[')
		for i, item := range typed {
			if i > 0 {
				out = append(out, ',')
			}
			b, err := marshalValue(item)
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
		out = append(out, ']')
		return out, nil
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sortKeys(keys)
		out := make([]byte, 0, 2+len(typed)*16)
		out = append(out, '{')
		for i, k := range keys {
			if i > 0 {
				out = append(out, ',')
			}
			kb, err := marshalString(k)
			if err != nil {
				return nil, err
			}
			out = append(out, kb...)
			out = append(out, ':')
			vb, err := marshalValue(typed[k])
			if err != nil {
				return nil, err
			}
			out = append(out, vb...)
		}
		out = append(out, '}')
		return out, nil
	case float32, float64:
		return nil, errFloat
	default:
		return nil, fmt.Errorf("jcs: unsupported value %T", v)
	}
}

func marshalNumber(n json.Number) ([]byte, error) {
	s := string(n)
	if s == "" {
		return nil, errors.New("jcs: empty number")
	}
	if strings.ContainsAny(s, ".eE") {
		return nil, errFloat
	}
	neg := strings.HasPrefix(s, "-")
	digits := s
	if neg {
		digits = digits[1:]
	}
	if digits == "" {
		return nil, errors.New("jcs: malformed number")
	}
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return nil, errOutOfRange
	}
	if u > maxSafeInteger {
		return nil, errOutOfRange
	}
	if u == 0 {
		return []byte("0"), nil
	}
	if neg {
		return []byte("-" + strconv.FormatUint(u, 10)), nil
	}
	return []byte(strconv.FormatUint(u, 10)), nil
}

func marshalString(s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, errInvalidUTF8
	}
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	for _, r := range s {
		switch r {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if r < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hexDigit(byte(r>>4)&0x0f), hexDigit(byte(r)&0x0f))
			} else {
				out = utf8.AppendRune(out, r)
			}
		}
	}
	out = append(out, '"')
	return out, nil
}

func hexDigit(b byte) byte {
	if b < 10 {
		return '0' + b
	}
	return 'a' + (b - 10)
}

func sortKeys(keys []string) {
	// Insertion sort keeps this small and allocation-free for the tiny objects
	// in a policy or release; keys compare by UTF-16 code units per RFC 8785.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && lessUTF16(keys[j], keys[j-1]); j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
