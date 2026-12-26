package secrets

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
)

// Bundle holds decrypted values for one service in memory. Its formatting and
// marshaling methods never expose values.
type Bundle struct {
	service Service
	count   int
	values  map[string][]byte
}

// NewBundle makes a bundle that owns copies of values.
func NewBundle(svc Service, values map[string][]byte) *Bundle {
	b := &Bundle{service: svc, count: len(values), values: make(map[string][]byte, len(values))}
	for k, v := range values {
		cp := make([]byte, len(v))
		copy(cp, v)
		b.values[k] = cp
	}
	return b
}

// Service returns the bundle's service.
func (b *Bundle) Service() Service {
	if b == nil {
		return ""
	}
	return b.service
}

// Names returns the sorted secret names in the bundle. It never returns
// values.
func (b *Bundle) Names() []string {
	if b == nil || b.values == nil {
		return nil
	}
	names := make([]string, 0, len(b.values))
	for k := range b.values {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Bytes returns a copy of the named value.
func (b *Bundle) Bytes(name string) ([]byte, error) {
	if b == nil || b.values == nil {
		return nil, fmt.Errorf("%w: %s", ErrMissingKey, name)
	}
	v, ok := b.values[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrMissingKey, name)
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

// Destroy clears the bundle's value buffers and forgets its values.
func (b *Bundle) Destroy() {
	if b == nil {
		return
	}
	for _, v := range b.values {
		clear(v)
	}
	b.values = nil
}

func (b *Bundle) redacted() string {
	if b == nil {
		return "secrets.Bundle(<nil>, redacted)"
	}
	unit := "values"
	if b.count == 1 {
		unit = "value"
	}
	return fmt.Sprintf("secrets.Bundle(%s, %d %s, redacted)", b.service, b.count, unit)
}

func (b *Bundle) String() string {
	return b.redacted()
}

func (b *Bundle) GoString() string {
	return b.redacted()
}

// Format implements fmt.Formatter so every formatting verb stays redacted.
func (b *Bundle) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte(b.redacted()))
}

// LogValue implements slog.LogValuer.
func (b *Bundle) LogValue() slog.Value {
	return slog.StringValue(b.redacted())
}

// MarshalJSON returns the redacted description as a JSON string.
func (b *Bundle) MarshalJSON() ([]byte, error) {
	return json.Marshal(b.redacted())
}

// MarshalText returns the redacted description as text.
func (b *Bundle) MarshalText() ([]byte, error) {
	return []byte(b.redacted()), nil
}
