// Package strictjson decodes strict JSON contracts: UTF-8 only, bounded size,
// no duplicate object keys, unknown fields refused and no trailing data.
package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf8"
)

// MaxDefaultBytes is a sane default document cap (1 MiB).
const MaxDefaultBytes = 1 << 20

// Unmarshal decodes data into dst using exact struct field names, rejecting
// unknown fields, duplicate keys, trailing data, invalid UTF-8 and documents
// larger than MaxDefaultBytes.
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
	if err := CheckDuplicateKeys(data); err != nil {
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
// duplicate key at any nesting depth.
func CheckDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // object: next token is a key; array handled by nesting depth
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("strictjson: %w", err)
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.object && top.expect {
				if _, isDelim := tok.(json.Delim); !isDelim {
					key, ok := tok.(string)
					if !ok {
						return fmt.Errorf("strictjson: object key is not a string")
					}
					if top.keys[key] {
						return fmt.Errorf("strictjson: duplicate object key %q", key)
					}
					top.keys[key] = true
					top.expect = false
					continue
				}
			}
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, expect: true})
			case '[':
				stack = append(stack, &frame{object: false})
			case '}', ']':
				if len(stack) == 0 {
					return fmt.Errorf("strictjson: unbalanced delimiter")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 {
					top := stack[len(stack)-1]
					if top.object && !top.expect {
						top.expect = true
					}
				}
			}
		default:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if top.object {
					if top.expect {
						return fmt.Errorf("strictjson: expected object key")
					}
					top.expect = true
				}
			}
		}
	}
}
