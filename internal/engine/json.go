package engine

import (
	"encoding/json"
	"fmt"
)

func outcomeName(o Outcome) (string, bool) {
	switch o {
	case OutcomeHeld:
		return "held", true
	case OutcomePending:
		return "pending", true
	case OutcomeApproved:
		return "approved", true
	default:
		return "", false
	}
}

// MarshalJSON writes "held", "pending" or "approved".
func (o Outcome) MarshalJSON() ([]byte, error) {
	name, ok := outcomeName(o)
	if !ok {
		return nil, fmt.Errorf("engine: unknown outcome %d", uint8(o))
	}
	return []byte(`"` + name + `"`), nil
}

// UnmarshalJSON rejects unknown outcomes rather than defaulting.
func (o *Outcome) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("engine: outcome: %w", err)
	}
	switch s {
	case "held":
		*o = OutcomeHeld
	case "pending":
		*o = OutcomePending
	case "approved":
		*o = OutcomeApproved
	default:
		return fmt.Errorf("engine: unknown outcome %q", s)
	}
	return nil
}

func verdictKindName(k VerdictKind) (string, bool) {
	switch k {
	case VerdictError:
		return "error", true
	case VerdictPass:
		return "pass", true
	case VerdictDeny:
		return "deny", true
	case VerdictGrey:
		return "grey", true
	default:
		return "", false
	}
}

// MarshalJSON writes "error", "pass", "deny" or "grey".
func (k VerdictKind) MarshalJSON() ([]byte, error) {
	name, ok := verdictKindName(k)
	if !ok {
		return nil, fmt.Errorf("engine: unknown verdict kind %d", uint8(k))
	}
	return []byte(`"` + name + `"`), nil
}

// UnmarshalJSON rejects unknown verdict kinds rather than defaulting.
func (k *VerdictKind) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("engine: verdict kind: %w", err)
	}
	switch s {
	case "error":
		*k = VerdictError
	case "pass":
		*k = VerdictPass
	case "deny":
		*k = VerdictDeny
	case "grey":
		*k = VerdictGrey
	default:
		return fmt.Errorf("engine: unknown verdict kind %q", s)
	}
	return nil
}

func checkModeName(m CheckMode) (string, bool) {
	switch m {
	case ModeRequired:
		return "required", true
	case ModeAdvisory:
		return "advisory", true
	default:
		return "", false
	}
}

// MarshalJSON writes "required" or "advisory".
func (m CheckMode) MarshalJSON() ([]byte, error) {
	name, ok := checkModeName(m)
	if !ok {
		return nil, fmt.Errorf("engine: unknown check mode %d", uint8(m))
	}
	return []byte(`"` + name + `"`), nil
}

// UnmarshalJSON rejects unknown check modes rather than defaulting.
func (m *CheckMode) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("engine: check mode: %w", err)
	}
	switch s {
	case "required":
		*m = ModeRequired
	case "advisory":
		*m = ModeAdvisory
	default:
		return fmt.Errorf("engine: unknown check mode %q", s)
	}
	return nil
}
