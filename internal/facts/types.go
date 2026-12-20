package facts

import (
	"encoding/json"
	"errors"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// Event types the signer reads (written by mc_app) and writes (by mc_signer),
// plus the app-written API token fact types projected into api_tokens.
const (
	TypePolicyVersion   = "policy.version"
	TypePRSnapshot      = "pr.snapshot"
	TypePRInput         = "pr.input"
	TypeVerdictRecorded = "verdict.recorded"
	TypeReleaseRecorded = "release.recorded"
	TypeSignerSettled   = "signer.settled"
	TypeAPITokenIssued  = "api_token.issued"
	TypeAPITokenRevoked = "api_token.revoked"
)

// Fact writers, checked on every loaded row.
const (
	WriterApp    = "mc_app"
	WriterSigner = "mc_signer"
)

var (
	// ErrNotFound means the org has no current policy or the PR has no current
	// snapshot.
	ErrNotFound = errors.New("facts: not found")
	// ErrStale means the requested policy hash, head or base is not current.
	ErrStale = errors.New("facts: stale")
)

// PolicyVersion is the payload of a policy.version event.
type PolicyVersion struct {
	Policy engine.Policy `json:"policy"`
}

// SnapshotEntry is one changed path in a pr.snapshot, with paths byte-for-byte
// as ingest saw them.
type SnapshotEntry struct {
	Status       string `json:"status"`
	Path         string `json:"path"`
	PreviousPath string `json:"previous_path"`
}

// SnapshotLink is one base or head tree symlink in a pr.snapshot.
type SnapshotLink struct {
	Side   string `json:"side"`
	Path   string `json:"path"`
	Target string `json:"target"`
}

// PRSnapshot is the payload of a pr.snapshot event. Subject is "<repo>#<pr>".
type PRSnapshot struct {
	Repo       string          `json:"repo"`
	PR         int64           `json:"pr"`
	Head       string          `json:"head"`
	Base       string          `json:"base"`
	Entries    []SnapshotEntry `json:"entries"`
	Links      []SnapshotLink  `json:"links"`
	Complete   bool            `json:"complete"`
	Initiators []int64         `json:"initiators"`
}

// Reason codes carried by pr.input. They are a closed set and sorted.
const (
	ReasonBinary               = "binary"
	ReasonBudget               = "budget"
	ReasonDiffTooLarge         = "diff_too_large"
	ReasonDiffUnavailable      = "diff_unavailable"
	ReasonFilesTruncated       = "files_truncated"
	ReasonInvalidPath          = "invalid_path"
	ReasonInitiatorsTruncated  = "initiators_truncated"
	ReasonLinkLoop             = "link_loop"
	ReasonLinksTruncated       = "links_truncated"
	ReasonMergeBaseUnavailable = "merge_base_unavailable"
	ReasonTooLarge             = "too_large"
)

// PRInput is the payload of a pr.input event. Subject is "<repo>#<pr>".
// The signer never reads it; it records the input hash and readability state.
type PRInput struct {
	Repo      string   `json:"repo"`
	PR        int64    `json:"pr"`
	Head      string   `json:"head"`
	Base      string   `json:"base"`
	InputHash string   `json:"input_hash"`
	Complete  bool     `json:"complete"`
	Readable  bool     `json:"readable"`
	Reasons   []string `json:"reasons"`
}

// ReleaseRecord is the payload of a release.recorded event. Assertions stay
// opaque until M2's verifier plugs into the signer; the signer never reads an
// engine.Signature from an event.
type ReleaseRecord struct {
	Action     engine.ReleaseAction `json:"action"`
	Assertions []json.RawMessage    `json:"assertions"`
}

// SettledFact is the payload of a signer.settled event, written by mc_signer
// after it posts a check run.
type SettledFact struct {
	DecisionID string             `json:"decision_id"`
	Key        engine.Key         `json:"key"`
	Class      engine.ChangeClass `json:"class"`
	Outcome    engine.Outcome     `json:"outcome"`
	Passes     bool               `json:"passes"`
	Conclusion string             `json:"conclusion"`
	CheckRunID int64              `json:"check_run_id"`
	Reasons    []engine.Reason    `json:"reasons"`
}

// APITokenIssued is the payload of an api_token.issued event. Subject is the
// token id. Hash is lowercase hex SHA-256 of the plaintext token; the
// plaintext is never written to the log.
type APITokenIssued struct {
	TokenID   string `json:"token_id"`
	Scope     string `json:"scope"`
	Owner     string `json:"owner"`
	ExpiresAt int64  `json:"expires_at"`
	Hash      string `json:"hash"`
}

// APITokenRevoked is the payload of an api_token.revoked event. Subject is
// the token id.
type APITokenRevoked struct {
	TokenID string `json:"token_id"`
}

// Request identifies the decision to load. It carries identifiers only.
type Request struct {
	Org        string
	Repo       string
	PR         int64
	Head       string
	Base       string
	PolicyHash string
	DecisionID string
}

// Input is the recomputation input loaded from the log for one decision.
type Input struct {
	Policy     engine.Policy
	PolicyHash string
	Snapshot   PRSnapshot
	Verdicts   []engine.Verdict
	Releases   []ReleaseRecord
}
