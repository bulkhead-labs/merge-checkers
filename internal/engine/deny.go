package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ActionDeny is the action constant of a signed deny.
const ActionDeny = "deny"

// DenyAction is exactly what a deny signs. Its action constant and field set
// differ from ReleaseAction and ProposalAction, so a signature over one can
// never be read as another. Reason is untrusted text.
type DenyAction struct {
	Action     string `json:"action"`
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	BaseRef    string `json:"base_ref"`
	Decision   string `json:"decision"`
	PolicyHash string `json:"policy_hash"`
	Reason     string `json:"reason"`
	Nonce      string `json:"nonce"`
	Expires    int64  `json:"expires"`
}

// Digest returns sha256(JCS(a)): the WebAuthn challenge. It fails closed like
// ReleaseAction.Digest.
func (a DenyAction) Digest() ([32]byte, error) {
	b, err := jcs.Marshal(a)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// ID returns the deny id: the action digest in lowercase hex, so naming the id
// commits to every signed field, the reason included.
func (a DenyAction) ID() (string, error) {
	sum, err := a.Digest()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

// Deny is one verified deny that covers the subject's commit. Needed is the
// lowest number of denies any policy has required from the time of this deny
// up to now, so raising the number never frees a denied change.
type Deny struct {
	ID     string `json:"id"`
	Person string `json:"person"`
	Needed int    `json:"needed"`
}

// DenyState says what the denies on the commit do to a decision. The zero
// value, DenyUnknown, never passes.
type DenyState uint8

const (
	DenyUnknown DenyState = iota
	DenyNone
	DenyBelow
	DenyStops
	DenyOverruled
)

func (s DenyState) name() (string, bool) {
	switch s {
	case DenyUnknown:
		return "unknown", true
	case DenyNone:
		return "none", true
	case DenyBelow:
		return "below", true
	case DenyStops:
		return "stops", true
	case DenyOverruled:
		return "overruled", true
	default:
		return "", false
	}
}

// MarshalJSON writes "unknown", "none", "below", "stops" or "overruled".
func (s DenyState) MarshalJSON() ([]byte, error) {
	name, ok := s.name()
	if !ok {
		return nil, fmt.Errorf("engine: unknown deny state %d", uint8(s))
	}
	return []byte(`"` + name + `"`), nil
}

// UnmarshalJSON rejects unknown deny states rather than defaulting.
func (s *DenyState) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("engine: deny state: %w", err)
	}
	for st := DenyUnknown; st <= DenyOverruled; st++ {
		if name, _ := st.name(); name == raw {
			*s = st
			return nil
		}
	}
	return fmt.Errorf("engine: unknown deny state %q", raw)
}

// DeniesStop reports whether denies stop the change: their distinct people
// reach the smallest Needed among them. Adding a deny can only stop more.
func DeniesStop(denies []Deny) bool {
	if len(denies) == 0 {
		return false
	}
	people := make(map[string]bool, len(denies))
	needed := denies[0].Needed
	for _, d := range denies {
		people[d.Person] = true
		needed = min(needed, d.Needed)
	}
	return len(people) >= needed
}

func validDenies(denies []Deny) bool {
	seen := make(map[string]bool, len(denies))
	for _, d := range denies {
		if !isLowerHexLen(d.ID, 64) || seen[d.ID] || d.Person == "" || !utf8.ValidString(d.Person) ||
			d.Needed < 1 || !inJCSRange(int64(d.Needed)) {
			return false
		}
		seen[d.ID] = true
	}
	return true
}

// ParseOverrules returns the deny ids in a ReleaseAction.Overrules value. An
// empty value lists none. ok is false unless the ids are 64 lowercase hex
// characters each, sorted, unique and joined by ",".
func ParseOverrules(overrules string) (ids []string, ok bool) {
	if overrules == "" {
		return nil, true
	}
	ids = strings.Split(overrules, ",")
	for i, id := range ids {
		if !isLowerHexLen(id, 64) || (i > 0 && !(ids[i-1] < id)) {
			return nil, false
		}
	}
	return ids, true
}

// overrulesDenies reports whether a release listing overrules may count: every
// listed id is a deny on this commit, and the denies it does not list do not
// stop the change. A deny the signer could not know about is never listed.
func overrulesDenies(denies []Deny, overrules string) bool {
	ids, ok := ParseOverrules(overrules)
	if !ok {
		return false
	}
	listed := make(map[string]bool, len(ids))
	for _, id := range ids {
		listed[id] = true
	}
	rest := make([]Deny, 0, len(denies))
	for _, d := range denies {
		if listed[d.ID] {
			delete(listed, d.ID)
			continue
		}
		rest = append(rest, d)
	}
	return len(listed) == 0 && !DeniesStop(rest)
}
