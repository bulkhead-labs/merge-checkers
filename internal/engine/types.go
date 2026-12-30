package engine

// ChangeClass is the class of a change: ordinary, sensitive or privileged.
// Any other value is invalid input.
type ChangeClass string

const (
	ClassOrdinary   ChangeClass = "ordinary"
	ClassSensitive  ChangeClass = "sensitive"
	ClassPrivileged ChangeClass = "privileged"
)

func validClass(c ChangeClass) bool {
	return c == ClassOrdinary || c == ClassSensitive || c == ClassPrivileged
}

// Key is the decision key: one decision per (org, repo, head, base, base_ref,
// policy). BaseRef is omitted when empty so pre-#187 decision ids still
// canonicalize and verify; Decide refuses an empty BaseRef so an old decision
// can never pass.
type Key struct {
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	BaseRef    string `json:"base_ref,omitempty"`
	PolicyHash string `json:"policy_hash"`
}

// Subject carries the decision key, the PR number (0 for a merge group), the
// change class and the GitHub ids of the people who authored, pushed to or
// approved the PR. InitiatorsComplete is true only when that list is known to
// be complete; the zero value, false, means the list may be incomplete, so the
// default initiator rule refuses every release. Denies are the verified denies
// that cover the commit, whichever PR they were made on; DeniesKnown is true
// only when they were all read and verified, and the zero value, false, never
// passes.
type Subject struct {
	Key                Key         `json:"key"`
	PR                 int64       `json:"pr"`
	Class              ChangeClass `json:"class"`
	Initiators         []int64     `json:"initiators"`
	InitiatorsComplete bool        `json:"initiators_complete"`
	Denies             []Deny      `json:"denies"`
	DeniesKnown        bool        `json:"denies_known"`
}

// Outcome is the decision outcome computed from verdicts alone. The zero
// value is OutcomeHeld.
type Outcome uint8

const (
	OutcomeHeld Outcome = iota
	OutcomePending
	OutcomeApproved
)

// VerdictKind is a run's answer. The zero value is VerdictError: an error
// verdict, like a known error, never passes.
type VerdictKind uint8

const (
	VerdictError VerdictKind = iota
	VerdictPass
	VerdictDeny
	VerdictGrey
)

// Verdict is one run's answer for one check.
type Verdict struct {
	Check    string      `json:"check"`
	Decision string      `json:"decision"`
	Kind     VerdictKind `json:"kind"`
	At       int64       `json:"at"`
	Run      string      `json:"run"`
}

// Reason is a stable code with an optional subject (check id or person) and
// run id. Reasons are sorted.
type Reason struct {
	Code    string `json:"code"`
	Subject string `json:"subject,omitempty"`
	Run     string `json:"run,omitempty"`
}

// CheckResult is the effective verdict for one policy check. Present is false
// when no verdict has arrived; Kind is then the zero value (error) and must
// not be read as an error verdict.
type CheckResult struct {
	Check   string      `json:"check"`
	Mode    CheckMode   `json:"mode"`
	Present bool        `json:"present"`
	Kind    VerdictKind `json:"kind"`
	Weight  int         `json:"weight"`
}

// ReleaseResult explains one release in the input. Releases are sorted by
// nonce (with a canonical tie-break).
type ReleaseResult struct {
	Nonce   string   `json:"nonce"`
	Counted bool     `json:"counted"`
	People  []string `json:"people"`
	Reasons []Reason `json:"reasons"`
}

// Decision is the output of Decide.
type Decision struct {
	ID         string          `json:"id"`
	Key        Key             `json:"key"`
	Class      ChangeClass     `json:"class"`
	Outcome    Outcome         `json:"outcome"`
	Valid      bool            `json:"valid"`
	Complete   bool            `json:"complete"`
	DenyWeight int             `json:"deny_weight"`
	PassWeight int             `json:"pass_weight"`
	Thresholds Thresholds      `json:"thresholds"`
	Verdicts   []CheckResult   `json:"verdicts"`
	Reasons    []Reason        `json:"reasons"`
	Releasable bool            `json:"releasable"`
	Released   bool            `json:"released"`
	Releases   []ReleaseResult `json:"releases"`
	Deny       DenyState       `json:"deny"`

	// decided and pass are set only by Decide. They are not serialized, so a
	// Decision constructed, unmarshaled or edited by hand cannot claim a pass.
	decided bool
	pass    bool
}

// Passes reports whether GitHub should see a pass: the verdicts approved the
// change and no deny stops it, or a counted release released a valid, complete
// decision that is held, needs a person or is stopped by a deny. A release never changes Outcome. Only a valid, complete Decision
// produced by Decide can pass; an unmarshaled, hand-built or edited Decision
// fails closed.
func (d Decision) Passes() bool {
	if !d.decided || !d.pass || !d.Valid || !d.Complete {
		return false
	}
	if d.Outcome == OutcomeApproved && (d.Deny == DenyNone || d.Deny == DenyBelow) {
		return true
	}
	return d.Deny != DenyUnknown && d.Deny != DenyStops && d.Releasable && d.Released
}

// Input is the complete, JSON-serialisable input to Decide, used for
// recomputation and golden vectors.
type Input struct {
	Policy   Policy    `json:"policy"`
	Subject  Subject   `json:"subject"`
	Verdicts []Verdict `json:"verdicts"`
	Releases []Release `json:"releases"`
}
