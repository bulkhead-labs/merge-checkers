// Package events implements the append-only, hash-chained event log: the
// versioned envelope, canonical JSON preimage, append path, projections,
// replay and verification.
package events

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

const (
	// Version is the event envelope version.
	Version = 1
	// MaxBodyBytes is the maximum canonical body size stored in events.body.
	MaxBodyBytes = 1048576
	// AtLayout is the only timestamp layout in a canonical body: UTC with
	// exactly 6 fractional digits, matching timestamptz precision.
	AtLayout = "2006-01-02T15:04:05.000000Z"
)

const maxSafeInteger = uint64(1) << 53

// ErrNotCanonical means a body decodes strictly but does not re-marshal to
// the same bytes.
var ErrNotCanonical = errors.New("events: body is not canonical")

var (
	atPattern   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$`)
	typePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
)

// Envelope is the versioned event record. Its canonical JSON is the hash
// preimage; the field tags are part of the spec.
type Envelope struct {
	V       int    `json:"v"`
	Org     string `json:"org"`
	Seq     int64  `json:"seq"`
	At      string `json:"at"`
	Type    string `json:"type"`
	Actor   string `json:"actor"`
	Subject string `json:"subject"`
	Writer  string `json:"writer"`
	Payload any    `json:"payload"`
}

// Draft is an event before the log assigns seq, at and writer.
type Draft struct {
	Type    string
	Actor   string
	Subject string
	Payload any
	// At overrides the log clock when non-zero.
	At time.Time
}

// Event is one stored event with its exact preimage and chain hashes.
type Event struct {
	Envelope
	Body     []byte
	PrevHash [32]byte
	Hash     [32]byte
}

func validateOrg(org string) error {
	if !utf8.ValidString(org) {
		return errors.New("events: org is not valid UTF-8")
	}
	if n := len(org); n < 1 || n > 255 {
		return fmt.Errorf("events: org length %d outside 1..255", n)
	}
	for _, r := range org {
		if unicode.IsControl(r) {
			return errors.New("events: org contains a control character")
		}
	}
	return nil
}

func validateText(field, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("events: %s is not valid UTF-8", field)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("events: %s contains a control character", field)
		}
	}
	return nil
}

func validateAt(at string) error {
	if !atPattern.MatchString(at) {
		return fmt.Errorf("events: at %q does not match %s", at, AtLayout)
	}
	t, err := time.Parse(AtLayout, at)
	if err != nil || t.UTC().Format(AtLayout) != at {
		return fmt.Errorf("events: at %q is not a valid UTC timestamp", at)
	}
	return nil
}

func validateEnvelope(env Envelope) error {
	if env.V != Version {
		return fmt.Errorf("events: unsupported version %d", env.V)
	}
	if err := validateOrg(env.Org); err != nil {
		return err
	}
	if env.Seq < 1 {
		return fmt.Errorf("events: seq %d must be at least 1", env.Seq)
	}
	if err := validateAt(env.At); err != nil {
		return err
	}
	if !typePattern.MatchString(env.Type) {
		return fmt.Errorf("events: invalid type %q", env.Type)
	}
	if err := validateText("actor", env.Actor); err != nil {
		return err
	}
	if err := validateText("subject", env.Subject); err != nil {
		return err
	}
	if err := validateText("writer", env.Writer); err != nil {
		return err
	}
	if n := len(env.Writer); n < 1 || n > 63 {
		return fmt.Errorf("events: writer length %d outside 1..63", n)
	}
	return nil
}

// CanonicalBody validates env and returns its exact canonical body bytes.
func CanonicalBody(env Envelope) ([]byte, error) {
	if err := validateEnvelope(env); err != nil {
		return nil, err
	}
	var payload any
	if raw, ok := env.Payload.(json.RawMessage); ok {
		v, err := parseStrict(raw)
		if err != nil {
			return nil, fmt.Errorf("events: payload: %w", err)
		}
		payload = v
	} else {
		raw, err := jcs.Marshal(env.Payload)
		if err != nil {
			return nil, fmt.Errorf("events: payload: %w", err)
		}
		v, err := parseStrict(raw)
		if err != nil {
			return nil, fmt.Errorf("events: payload: %w", err)
		}
		payload = v
	}
	if _, ok := payload.(map[string]any); !ok {
		return nil, errors.New("events: payload must be a JSON object")
	}
	env.Payload = payload
	body, err := jcs.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("events: canonicalize envelope: %w", err)
	}
	if len(body) > MaxBodyBytes {
		return nil, fmt.Errorf("events: body is %d bytes, over the %d byte limit", len(body), MaxBodyBytes)
	}
	return body, nil
}

// Decode strictly parses a canonical event body and verifies it re-marshals
// byte-for-byte. Invalid UTF-8, duplicate keys, floats, out-of-range
// integers, unknown fields and wrong versions are refused.
func Decode(body []byte) (Envelope, error) {
	if len(body) == 0 || len(body) > MaxBodyBytes {
		return Envelope{}, fmt.Errorf("events: body length %d outside 1..%d", len(body), MaxBodyBytes)
	}
	val, err := parseStrict(body)
	if err != nil {
		return Envelope{}, fmt.Errorf("events: decode body: %w", err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return Envelope{}, errors.New("events: body is not a JSON object")
	}
	wantKeys := []string{"v", "org", "seq", "at", "type", "actor", "subject", "writer", "payload"}
	if len(obj) != len(wantKeys) {
		return Envelope{}, errors.New("events: body has missing or unknown fields")
	}
	for _, key := range wantKeys {
		if _, ok := obj[key]; !ok {
			return Envelope{}, fmt.Errorf("events: body missing field %q", key)
		}
	}
	vNum, ok := obj["v"].(json.Number)
	if !ok || string(vNum) != "1" {
		return Envelope{}, errors.New("events: v must be 1")
	}
	seqNum, ok := obj["seq"].(json.Number)
	if !ok {
		return Envelope{}, errors.New("events: seq is not a number")
	}
	seq, err := strconv.ParseInt(string(seqNum), 10, 64)
	if err != nil || seq < 1 {
		return Envelope{}, errors.New("events: invalid seq")
	}
	strField := func(name string) (string, error) {
		s, ok := obj[name].(string)
		if !ok {
			return "", fmt.Errorf("events: %s is not a string", name)
		}
		return s, nil
	}
	org, err := strField("org")
	if err != nil {
		return Envelope{}, err
	}
	at, err := strField("at")
	if err != nil {
		return Envelope{}, err
	}
	typ, err := strField("type")
	if err != nil {
		return Envelope{}, err
	}
	actor, err := strField("actor")
	if err != nil {
		return Envelope{}, err
	}
	subject, err := strField("subject")
	if err != nil {
		return Envelope{}, err
	}
	writer, err := strField("writer")
	if err != nil {
		return Envelope{}, err
	}
	payload, ok := obj["payload"].(map[string]any)
	if !ok {
		return Envelope{}, errors.New("events: payload must be a JSON object")
	}
	env := Envelope{
		V:       1,
		Org:     org,
		Seq:     seq,
		At:      at,
		Type:    typ,
		Actor:   actor,
		Subject: subject,
		Writer:  writer,
		Payload: payload,
	}
	if err := validateEnvelope(env); err != nil {
		return Envelope{}, err
	}
	canonical, err := jcs.Marshal(env)
	if err != nil {
		return Envelope{}, fmt.Errorf("events: canonicalize body: %w", err)
	}
	if !bytes.Equal(canonical, body) {
		return Envelope{}, ErrNotCanonical
	}
	return env, nil
}

// Hash returns sha256(prev_hash || body).
func Hash(prev [32]byte, body []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(prev[:])
	_, _ = h.Write(body)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func parseStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	if err := jcs.CheckSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing token %v after JSON value", tok)
		}
		return nil, err
	}
	return v, nil
}

func parseValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate object key %q", key)
				}
				val, err := parseValue(dec)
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
				return nil, errors.New("malformed object")
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, errors.New("malformed array")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", delim)
		}
	}
	switch v := tok.(type) {
	case json.Number:
		if err := validateNumber(string(v)); err != nil {
			return nil, err
		}
		return v, nil
	case string, bool, nil:
		return v, nil
	default:
		return nil, fmt.Errorf("unexpected token %T", tok)
	}
}

func validateNumber(s string) error {
	if strings.ContainsAny(s, ".eE") {
		return fmt.Errorf("non-integer number %q", s)
	}
	digits := strings.TrimPrefix(s, "-")
	if digits == "" {
		return fmt.Errorf("malformed number %q", s)
	}
	u, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return fmt.Errorf("integer %q outside +/-2^53", s)
	}
	if u > maxSafeInteger {
		return fmt.Errorf("integer %q outside +/-2^53", s)
	}
	return nil
}

func formatAt(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(AtLayout)
}

func parseAt(s string) (time.Time, error) {
	return time.Parse(AtLayout, s)
}
