// Package strictjson decodes strict JSON contracts: UTF-8 only, bounded size,
// exact-case object field names, no duplicate or case-variant duplicate object
// keys, unknown fields refused and no trailing data.
package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDefaultBytes is a sane default document cap (1 MiB).
const MaxDefaultBytes = 1 << 20

// Unmarshal decodes data into dst using exact struct field names, rejecting
// unknown fields, duplicate keys (including case-variant duplicates), trailing
// data, invalid UTF-8 and documents larger than MaxDefaultBytes.
func Unmarshal(data []byte, dst any) error {
	return UnmarshalLimit(data, dst, MaxDefaultBytes)
}

// UnmarshalLimit is Unmarshal with an explicit byte cap.
func UnmarshalLimit(data []byte, dst any, maxBytes int) error {
	if maxBytes <= 0 || len(data) > maxBytes {
		return fmt.Errorf("strictjson: document exceeds %d bytes", maxBytes)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("strictjson: document is not valid UTF-8")
	}
	if err := validateKeys(data, reflect.TypeOf(dst)); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("strictjson: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("strictjson: trailing data after JSON value")
	}
	return nil
}

// CheckDuplicateKeys walks the token stream and rejects any object with a
// duplicate key (exact or case-variant) at any nesting depth.
func CheckDuplicateKeys(data []byte) error {
	return validateKeys(data, nil)
}

// validateKeys walks the token stream, rejecting duplicate object keys,
// case-variant duplicate object keys, and (when dstType describes a struct
// tree) object fields whose names do not exactly match a JSON tag/field name.
// encoding/json alone matches struct fields case-insensitively and accepts
// case-variant duplicate keys, so this check runs before decoding.
func validateKeys(data []byte, dstType reflect.Type) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v := keyValidator{dec: dec}
	if err := v.parseValue(dstType); err != nil {
		if err == io.EOF {
			return fmt.Errorf("strictjson: unexpected EOF")
		}
		return fmt.Errorf("strictjson: %w", err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("strictjson: trailing data after JSON value: %v", tok)
		}
		return fmt.Errorf("strictjson: %w", err)
	}
	return nil
}

type keyValidator struct {
	dec *json.Decoder
}

func (v *keyValidator) parseValue(t reflect.Type) error {
	tok, err := v.dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		if err := v.parseObject(t); err != nil {
			return err
		}
		end, err := v.dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("malformed JSON object")
		}
		return nil
	case '[':
		if err := v.parseArray(t); err != nil {
			return err
		}
		end, err := v.dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("malformed JSON array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func (v *keyValidator) parseObject(t reflect.Type) error {
	t = indirectType(t)
	var fields map[string]reflect.Type
	if t != nil && t.Kind() == reflect.Struct {
		fields = structJSONFields(t)
	}
	seen := map[string]bool{}
	folded := map[string]string{}
	for v.dec.More() {
		keyTok, err := v.dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("object key is not a string")
		}
		if seen[key] {
			return fmt.Errorf("duplicate object key %q", key)
		}
		seen[key] = true
		fold := foldKey(key)
		if prev, exists := folded[fold]; exists {
			return fmt.Errorf("case-variant duplicate object key %q conflicts with %q", key, prev)
		}
		folded[fold] = key
		var child reflect.Type
		switch {
		case t != nil && t.Kind() == reflect.Struct:
			ft, ok := fields[key]
			if !ok {
				return fmt.Errorf("unknown or wrong-case object field %q", key)
			}
			child = ft
		case t != nil && t.Kind() == reflect.Map:
			child = t.Elem()
		}
		if err := v.parseValue(child); err != nil {
			return err
		}
	}
	return nil
}

func (v *keyValidator) parseArray(t reflect.Type) error {
	t = indirectType(t)
	var elem reflect.Type
	if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
		elem = t.Elem()
	}
	for v.dec.More() {
		if err := v.parseValue(elem); err != nil {
			return err
		}
	}
	return nil
}

// foldKey maps each rune to the smallest rune in its Unicode simple-fold
// cycle, matching encoding/json's case-insensitive field matching equivalence.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		b.WriteRune(min)
	}
	return b.String()
}

func indirectType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func structJSONFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	collectStructFields(t, out)
	return out
}

func collectStructFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			if f.Anonymous {
				if ft := indirectType(f.Type); ft != nil && ft.Kind() == reflect.Struct {
					collectStructFields(ft, out)
					continue
				}
			}
			name = f.Name
		}
		if _, exists := out[name]; !exists {
			out[name] = f.Type
		}
	}
}
