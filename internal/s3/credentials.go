package s3

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
)

const (
	maxAccessKeyBytes    = 256
	maxSecretKeyBytes    = 4096
	maxSessionTokenBytes = 8192
)

// Secret holds raw credential bytes in memory. Its String, GoString, Format,
// LogValue, JSON and Text methods are always redacted. Clear zeroes the
// backing buffer; callers must not keep using a copy after Clear.
type Secret struct {
	raw []byte
}

// NewSecret copies raw into an owned Secret.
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

func (s Secret) redacted() string { return "s3.Secret(redacted)" }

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

// Credentials holds static SigV4 credentials. It is always redacted when
// printed, logged or marshaled and Clear zeroes every field.
type Credentials struct {
	accessKeyID  Secret
	secretKey    Secret
	sessionToken Secret
}

// NewCredentials copies the access key id, secret access key and optional
// session token into redacted Credentials. Secret and token are stored in
// owned byte slices; callers should clear their own copies afterwards.
func NewCredentials(accessKeyID string, secretAccessKey, sessionToken []byte) Credentials {
	return Credentials{
		accessKeyID:  NewSecret([]byte(accessKeyID)),
		secretKey:    NewSecret(secretAccessKey),
		sessionToken: NewSecret(sessionToken),
	}
}

// Clear zeroes and drops all credential bytes. It is safe to call more than
// once.
func (c *Credentials) Clear() {
	if c == nil {
		return
	}
	c.accessKeyID.Clear()
	c.secretKey.Clear()
	c.sessionToken.Clear()
}

// IsEmpty reports whether credentials have no fields.
func (c Credentials) IsEmpty() bool {
	return c.accessKeyID.IsEmpty() && c.secretKey.IsEmpty() && c.sessionToken.IsEmpty()
}

func (c Credentials) redacted() string { return "s3.Credentials(redacted)" }

func (c Credentials) String() string   { return c.redacted() }
func (c Credentials) GoString() string { return c.redacted() }

// Format implements fmt.Formatter so every formatting verb stays redacted.
func (c Credentials) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte(c.redacted()))
}

// LogValue implements slog.LogValuer.
func (c Credentials) LogValue() slog.Value { return slog.StringValue(c.redacted()) }

// MarshalJSON returns the redacted description as a JSON string.
func (c Credentials) MarshalJSON() ([]byte, error) { return json.Marshal(c.redacted()) }

// MarshalText returns the redacted description as text.
func (c Credentials) MarshalText() ([]byte, error) { return []byte(c.redacted()), nil }

func (c Credentials) validate() error {
	if len(c.accessKeyID.bytes()) == 0 || len(c.accessKeyID.bytes()) > maxAccessKeyBytes {
		return inputError("credentials", "access key id is empty or too long")
	}
	if !validAccessKeyID(c.accessKeyID.bytes()) {
		return inputError("credentials", "access key id contains invalid characters")
	}
	if len(c.secretKey.bytes()) == 0 || len(c.secretKey.bytes()) > maxSecretKeyBytes {
		return inputError("credentials", "secret access key is empty or too long")
	}
	if !validCredentialBytes(c.secretKey.bytes()) {
		return inputError("credentials", "secret access key contains invalid characters")
	}
	if token := c.sessionToken.bytes(); len(token) > maxSessionTokenBytes {
		return inputError("credentials", "session token is too long")
	} else if len(token) > 0 && !validCredentialBytes(token) {
		return inputError("credentials", "session token contains invalid characters")
	}
	return nil
}

func validCredentialBytes(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validAccessKeyID(b []byte) bool {
	if len(b) == 0 || len(b) > maxAccessKeyBytes {
		return false
	}
	for _, c := range b {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func (c Credentials) copy() Credentials {
	return Credentials{
		accessKeyID:  NewSecret(c.accessKeyID.bytes()),
		secretKey:    NewSecret(c.secretKey.bytes()),
		sessionToken: NewSecret(c.sessionToken.bytes()),
	}
}

// CredentialsSource supplies static credentials to the client. The client
// clears the returned Credentials after copying them, and clears its own copy
// on Close. Implementations live at the command boundary (for example a
// sealed SOPS bundle in cmd/mc) or in tests.
type CredentialsSource interface {
	Credentials() (Credentials, error)
}

// CredentialsFunc adapts a function to CredentialsSource.
type CredentialsFunc func() (Credentials, error)

// Credentials implements CredentialsSource.
func (f CredentialsFunc) Credentials() (Credentials, error) {
	if f == nil {
		return Credentials{}, errors.New("s3: no credentials source")
	}
	return f()
}
