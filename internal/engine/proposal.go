package engine

import (
	"crypto/sha256"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ProposalAction is exactly what a settings or key proposal approval signs:
// sha256(JCS(action, org, base_policy_hash, applies_at, nonce, expires,
// ...type fields)). Type fields are omitted when empty so each action type has
// one canonical shape: policy.change adds policy_hash (the new policy's
// hash), person.add adds github_login and roles (and first_key: true when the
// base policy uses one approval round, allowing one first-key invite),
// key.enroll adds person_id and key.revoke adds credential_id.
type ProposalAction struct {
	Action         string   `json:"action"`
	Org            string   `json:"org"`
	BasePolicyHash string   `json:"base_policy_hash"`
	AppliesAt      int64    `json:"applies_at"`
	Nonce          string   `json:"nonce"`
	Expires        int64    `json:"expires"`
	PolicyHash     string   `json:"policy_hash,omitempty"`
	GitHubLogin    string   `json:"github_login,omitempty"`
	Roles          []string `json:"roles,omitempty"`
	FirstKey       bool     `json:"first_key,omitempty"`
	PersonID       string   `json:"person_id,omitempty"`
	CredentialID   string   `json:"credential_id,omitempty"`
}

// Digest returns sha256(JCS(a)): the WebAuthn challenge and the value stored
// and recomputed by the server. It fails closed when the action cannot be
// canonicalized (invalid UTF-8 or an integer outside +/-2^53); callers must
// fail closed and never treat the zero digest as valid.
func (a ProposalAction) Digest() ([32]byte, error) {
	b, err := jcs.Marshal(a)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}
