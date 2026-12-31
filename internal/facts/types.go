package facts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// Event types the signer reads (written by mc_app) and writes (by mc_signer),
// plus the app-written API token fact types projected into api_tokens.
const (
	TypePolicyVersion    = "policy.version"
	TypePRSnapshot       = "pr.snapshot"
	TypePRInput          = "pr.input"
	TypeDecisionOpened   = "decision.opened"
	TypeRunRecorded      = "run.recorded"
	TypeVerdictRecorded  = "verdict.recorded"
	TypeDecisionRecorded = "decision.recorded"
	TypeReleaseRequested = "release.requested"
	TypeReleaseRecorded  = "release.recorded"
	TypeDenyRecorded     = "deny.recorded"
	TypeSignerPosting    = "signer.posting"
	TypeSignerSettled    = "signer.settled"
	TypeAPITokenIssued   = "api_token.issued"
	TypeAPITokenRevoked  = "api_token.revoked"

	TypeProposalCreated    = "proposal.created"
	TypeProposalApproved   = "proposal.approved"
	TypeProposalApplied    = "proposal.applied"
	TypeProposalSuperseded = "proposal.superseded"
	TypeProposalRejected   = "proposal.rejected"
)

// Fact writers, checked on every loaded row.
const (
	WriterApp    = "mc_app"
	WriterSigner = "mc_signer"
	WriterWorker = "mc_worker"
)

var (
	// ErrNotFound means the org has no current policy or the PR has no current
	// snapshot.
	ErrNotFound = errors.New("facts: not found")
	// ErrInvalid means a stored fact row failed hash, writer, column or strict
	// payload verification. Callers fail closed and never return partial data.
	ErrInvalid = errors.New("facts: invalid fact")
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
// InitiatorsComplete is true only when every commit and review page was read
// in full; false means the initiator list may be missing people.
type PRSnapshot struct {
	Repo               string          `json:"repo"`
	PR                 int64           `json:"pr"`
	Head               string          `json:"head"`
	Base               string          `json:"base"`
	BaseRef            string          `json:"base_ref,omitempty"`
	Entries            []SnapshotEntry `json:"entries"`
	Links              []SnapshotLink  `json:"links"`
	Complete           bool            `json:"complete"`
	Initiators         []int64         `json:"initiators"`
	InitiatorsComplete bool            `json:"initiators_complete"`
}

// NewSubject builds an engine subject from a snapshot, copying the initiators
// and whether the initiator list is complete. denies are the verified denies on
// the commit: pass a non-nil empty slice when there are none, because nil means
// they are not known and the decision can never pass. The app and the signer
// both use it so they cannot build different subjects for the same decision.
func NewSubject(key engine.Key, pr int64, class engine.ChangeClass, snap PRSnapshot, denies []engine.Deny) engine.Subject {
	return engine.Subject{
		Key:                key,
		PR:                 pr,
		Class:              class,
		Initiators:         append([]int64(nil), snap.Initiators...),
		InitiatorsComplete: snap.InitiatorsComplete,
		Denies:             denies,
		DeniesKnown:        denies != nil,
	}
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
	BaseRef   string   `json:"base_ref,omitempty"`
	InputHash string   `json:"input_hash"`
	Complete  bool     `json:"complete"`
	Readable  bool     `json:"readable"`
	Reasons   []string `json:"reasons"`
}

// DecisionOpened is the payload of a decision.opened event. Subject is the
// decision id. The signer reads it only to judge a success that may still show on
// a denied commit.
type DecisionOpened struct {
	DecisionID  string             `json:"decision_id"`
	Key         engine.Key         `json:"key"`
	PR          int64              `json:"pr"`
	Class       engine.ChangeClass `json:"class"`
	SnapshotSeq int64              `json:"snapshot_seq"`
	InputHash   string             `json:"input_hash"`
	Checks      []string           `json:"checks"`
}

// RunRecorded is the payload of a run.recorded event. Subject is the decision
// id. Output is the hex digest of the raw output blob. The signer never reads
// it.
type RunRecorded struct {
	Run        string             `json:"run"`
	Decision   string             `json:"decision"`
	Check      string             `json:"check"`
	InputHash  string             `json:"input_hash"`
	Attempts   int64              `json:"attempts"`
	Outcome    engine.VerdictKind `json:"outcome"`
	Error      string             `json:"error"`
	Provider   string             `json:"provider"`
	Model      string             `json:"model"`
	Output     string             `json:"output"`
	CostMicros int64              `json:"cost_micros"`
	TokensIn   int64              `json:"tokens_in"`
	TokensOut  int64              `json:"tokens_out"`
	LatencyMS  int64              `json:"latency_ms"`
}

// DecisionRecorded is the payload of a decision.recorded event. Subject is the
// decision id. It is the app's view, and the signer never takes a result from it.
// On a commit with denies it only reads that a pass was recorded, and when, to
// judge the releases that pass counted as they stood then.
// Deny is "stops" when denies stopped the change, "overruled" when a release
// overruled them, and omitted otherwise.
type DecisionRecorded struct {
	DecisionID string             `json:"decision_id"`
	Class      engine.ChangeClass `json:"class"`
	Outcome    engine.Outcome     `json:"outcome"`
	Valid      bool               `json:"valid"`
	Complete   bool               `json:"complete"`
	Passes     bool               `json:"passes"`
	Reasons    []engine.Reason    `json:"reasons"`
	Deny       string             `json:"deny,omitempty"`
}

// Values of DecisionRecorded.Deny.
const (
	DecisionDenyStops     = "stops"
	DecisionDenyOverruled = "overruled"
)

// RecordedDeny returns the DecisionRecorded.Deny value for a decision's deny
// state: empty when no deny stopped the change.
func RecordedDeny(s engine.DenyState) string {
	switch s {
	case engine.DenyStops:
		return DecisionDenyStops
	case engine.DenyOverruled:
		return DecisionDenyOverruled
	default:
		return ""
	}
}

// RunID returns the deterministic run id for one (decision, check, input)
// triple: hex(sha256(JCS({decision_id, check, input_hash}))).
func RunID(decisionID, checkID, inputHash string) string {
	doc := struct {
		Decision  string `json:"decision_id"`
		Check     string `json:"check"`
		InputHash string `json:"input_hash"`
	}{
		Decision:  decisionID,
		Check:     checkID,
		InputHash: inputHash,
	}
	b, err := jcs.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReleaseRequested is the payload of a release.requested event. Subject is
// the release_request_id. The signer never reads it.
type ReleaseRequested struct {
	ReleaseRequestID string               `json:"release_request_id"`
	Action           engine.ReleaseAction `json:"action"`
}

// ReleaseRecorded is the payload of a release.recorded event. Subject is the
// decision id. The signer never reads an engine.Signature from an event.
type ReleaseRecorded struct {
	Action     engine.ReleaseAction `json:"action"`
	Assertions []json.RawMessage    `json:"assertions"`
}

// ReleaseRecord is the payload of a release.recorded event. Seq and At are
// metadata from the already verified event row: At is the signing time
// (signed_at) for assertions from this record. The signer never reads an
// engine.Signature from an event.
type ReleaseRecord struct {
	Action     engine.ReleaseAction `json:"action"`
	Assertions []json.RawMessage    `json:"assertions"`
	Seq        int64                `json:"-"`
	At         time.Time            `json:"-"`
}

// PostingFact is the payload of a signer.posting event. Subject is the decision
// id. In an org with a deny, mc_signer writes it before it posts a success, so a
// success whose answer is lost, or that is posted just before a crash, is in the
// log all the same.
type PostingFact struct {
	DecisionID string     `json:"decision_id"`
	Key        engine.Key `json:"key"`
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
	BaseRef    string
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
