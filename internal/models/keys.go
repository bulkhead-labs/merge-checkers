package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

const (
	maxAPIKeyBytes = 8192
	maxKeyNameLen  = 64
)

// Secret holds raw model key bytes in memory. Its formatting, logging and
// marshaling methods are always redacted, and Clear zeroes the backing buffer.
// Callers must not copy a Secret and then keep using the copy after Clear.
type Secret struct {
	raw []byte
}

// NewSecret copies raw into an owned Secret. The caller should clear its own
// copy of raw after calling NewSecret.
func NewSecret(raw []byte) Secret {
	if len(raw) == 0 {
		return Secret{}
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return Secret{raw: cp}
}

// IsEmpty reports whether the secret has no bytes.
func (s Secret) IsEmpty() bool { return len(s.raw) == 0 }

// Clear zeroes and drops the secret bytes. It is safe to call more than once.
func (s *Secret) Clear() {
	if s == nil {
		return
	}
	clear(s.raw)
	s.raw = nil
}

func (s Secret) bytes() []byte { return s.raw }

func (s Secret) redacted() string { return "models.Secret(redacted)" }

func (s Secret) String() string   { return s.redacted() }
func (s Secret) GoString() string { return s.redacted() }

// Format implements fmt.Formatter so every formatting verb stays redacted.
func (s Secret) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte(s.redacted()))
}

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.redacted()) }

// MarshalJSON returns the redacted description as a JSON string.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.redacted()) }

// MarshalText returns the redacted description as text.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.redacted()), nil }

// KeySource supplies model keys to adapters. Implementations live in cmd/mc
// (the worker SOPS bundle wrapped in HostBoundKeySource) or tests. Key is
// given the exact base URL the key will be sent to, so no caller can obtain a
// key without naming its destination; an implementation must enforce the
// worker key-to-host binding and return model_host_not_allowed when the host
// is not listed or the key has no binding. Key returns a copy of the named key
// and an error if it is absent; adapters clear the returned Secret after use.
type KeySource interface {
	Key(name, baseURL string) (Secret, error)
}

// KeySourceFunc adapts a function to KeySource.
type KeySourceFunc func(name, baseURL string) (Secret, error)

// Key implements KeySource.
func (f KeySourceFunc) Key(name, baseURL string) (Secret, error) {
	if f == nil {
		return Secret{}, errors.New("models: no key source")
	}
	return f(name, baseURL)
}

// ValidateKeyName checks the policy-safe key name pattern
// ^[a-z][a-z0-9_]{0,63}$ without exposing key material.
func ValidateKeyName(name string) error {
	if len(name) == 0 || len(name) > maxKeyNameLen {
		return fmt.Errorf("key name is empty or too long")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if c < 'a' || c > 'z' {
				return fmt.Errorf("key name must start with a lowercase letter")
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return fmt.Errorf("key name contains an invalid character")
	}
	if strings.HasSuffix(name, HostBindingSuffix) {
		return fmt.Errorf("key name uses the reserved host binding suffix")
	}
	return nil
}

func validateKeyBytes(key []byte) bool {
	if len(key) == 0 || len(key) > maxAPIKeyBytes {
		return false
	}
	for _, b := range key {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func resolveSecret(source KeySource, name, baseURL string) (Secret, error) {
	if source == nil {
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	if err := ValidateKeyName(name); err != nil {
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	secret, err := source.Key(name, baseURL)
	if err != nil {
		secret.Clear()
		var me *Error
		if errors.As(err, &me) && me.Code == CodeModelHostNotAllowed {
			return Secret{}, &Error{Code: CodeModelHostNotAllowed}
		}
		if errors.As(err, &me) && me.Code == CodeModelConfigInvalid {
			return Secret{}, &Error{Code: CodeModelConfigInvalid}
		}
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	if secret.IsEmpty() || !validateKeyBytes(secret.bytes()) {
		secret.Clear()
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	return secret, nil
}
