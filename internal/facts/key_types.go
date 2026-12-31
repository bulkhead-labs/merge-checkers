package facts

import "time"

// Key event types written by mc_app and read through the verified loaders in
// this package. The contract is docs/spec/key-events.md.
const (
	TypeGateRPConfigured            = "gate.rp_configured"
	TypePersonAdded                 = "person.added"
	TypePersonGitHubLinked          = "person.github_linked"
	TypeCredentialEnrolled          = "credential.enrolled"
	TypeCredentialRevoked           = "credential.revoked"
	TypeCredentialAsserted          = "credential.asserted"
	TypeCredentialCounterRegression = "credential.counter_regression"
	TypeSessionStarted              = "session.started"
	TypeSessionEnded                = "session.ended"
)

// Key-event limits and closed sets.
const (
	// AlgES256 is COSE algorithm -7, the only algorithm accepted in v0.1.
	AlgES256 int64 = -7
	// MaxSafeInteger is the largest absolute integer allowed in a payload.
	MaxSafeInteger int64 = 1 << 53
	// MaxSignCount is the largest WebAuthn signature counter (2^32 - 1).
	MaxSignCount int64 = 4294967295
)

// Closed sets for key events.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"

	PurposeSignIn   = "sign_in"
	PurposeEnroll   = "enroll"
	PurposeRelease  = "release"
	PurposeProposal = "proposal"
	PurposeRevoke   = "revoke"
	PurposeDeny     = "deny"
	PurposeReject   = "reject"
)

// GateRPConfigured is the payload of gate.rp_configured. Subject is the rp_id.
type GateRPConfigured struct {
	RPID   string `json:"rp_id"`
	Origin string `json:"origin"`
}

// PersonAdded is the payload of person.added. Subject is the person_id.
// AccessVersion 0 is the old two-field form with sorted legacy roles;
// AccessVersion 2 is the new form with no roles, which must be followed by
// person.roles_set in the same transaction.
type PersonAdded struct {
	PersonID      string   `json:"person_id"`
	Roles         []string `json:"roles,omitempty"`
	AccessVersion int64    `json:"access_version,omitempty"`
}

// PersonGitHubLinked is the payload of person.github_linked. Subject is the
// person_id.
type PersonGitHubLinked struct {
	PersonID    string `json:"person_id"`
	GitHubLogin string `json:"github_login"`
	GitHubID    int64  `json:"github_id"`
}

// CredentialEnrolled is the payload of credential.enrolled. Subject is the
// credential_id. PublicKey is the canonical unpadded base64url SPKI DER;
// UsableAfter is Unix seconds fixed at enrollment.
type CredentialEnrolled struct {
	CredentialID   string `json:"credential_id"`
	PersonID       string `json:"person_id"`
	Alg            int64  `json:"alg"`
	PublicKey      string `json:"public_key"`
	AAGUID         string `json:"aaguid"`
	BackupEligible bool   `json:"backup_eligible"`
	UsableAfter    int64  `json:"usable_after"`
}

// CredentialRevoked is the payload of credential.revoked. Subject is the
// credential_id.
type CredentialRevoked struct {
	CredentialID string `json:"credential_id"`
}

// CredentialAsserted is the payload of credential.asserted. Subject is the
// credential_id. One event is written per accepted assertion.
type CredentialAsserted struct {
	CredentialID string `json:"credential_id"`
	PersonID     string `json:"person_id"`
	Nonce        string `json:"nonce"`
	SignCount    int64  `json:"sign_count"`
	Purpose      string `json:"purpose"`
	Action       string `json:"action"`
}

// CredentialCounterRegression is the payload of
// credential.counter_regression. Subject is the credential_id.
type CredentialCounterRegression struct {
	CredentialID       string `json:"credential_id"`
	PersonID           string `json:"person_id"`
	Nonce              string `json:"nonce"`
	PresentedSignCount int64  `json:"presented_sign_count"`
	StoredSignCount    int64  `json:"stored_sign_count"`
	Purpose            string `json:"purpose"`
	Action             string `json:"action"`
}

// SessionStarted is the payload of session.started. Subject is the session_id.
// TokenHash is the lowercase hex SHA-256 of the random session token; the
// plaintext token is never in the event.
type SessionStarted struct {
	SessionID    string `json:"session_id"`
	PersonID     string `json:"person_id"`
	CredentialID string `json:"credential_id"`
	TokenHash    string `json:"token_hash"`
	ExpiresAt    int64  `json:"expires_at"`
}

// SessionEnded is the payload of session.ended. Subject is the session_id.
type SessionEnded struct {
	SessionID string `json:"session_id"`
}

// CredentialAssertedEvent is one verified credential.asserted row with its
// event position and time.
type CredentialAssertedEvent struct {
	Seq     int64
	At      time.Time
	Payload CredentialAsserted
}

// CredentialCounterRegressionEvent is one verified credential.counter_regression
// row with its event position and time.
type CredentialCounterRegressionEvent struct {
	Seq     int64
	At      time.Time
	Payload CredentialCounterRegression
}

// CredentialTimelineEntry is one asserted or regression event in log order.
type CredentialTimelineEntry struct {
	Seq        int64
	At         time.Time
	Type       string
	Asserted   *CredentialAsserted
	Regression *CredentialCounterRegression
}

// CredentialState is the verified fact state of one credential rebuilt from
// the log: enrollment, optional revocation and the counter timeline.
type CredentialState struct {
	Enrolled    CredentialEnrolled
	EnrolledSeq int64
	EnrolledAt  time.Time
	Revoked     bool
	RevokedSeq  int64
	RevokedAt   time.Time
	Assertions  []CredentialAssertedEvent
	Regressions []CredentialCounterRegressionEvent
	SignCount   uint32
}

// PersonRecord is a person's verified identity facts with their event
// positions and times, used to cross-check projections on read paths.
type PersonRecord struct {
	Added    PersonAdded
	AddedSeq int64
	AddedAt  time.Time
	Link     *PersonGitHubLinked
	LinkSeq  int64
	LinkAt   time.Time
}
