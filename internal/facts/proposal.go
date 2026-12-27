package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Proposal activation precondition codes carried by proposal.superseded.
const (
	SupersededStaleBase    = "stale_base"
	SupersededPrecondition = "precondition"
)

// DefaultProposalLifetime is how long a proposal stays open for approvals
// (24 hours). Times use the injectable policy/API clock, never a request value.
const DefaultProposalLifetime int64 = 24 * 60 * 60

// ProposalCreated is the payload of a proposal.created event. Subject is the
// proposal_id. Policy is present only for policy.change and carries the full
// new policy document; the signed action carries only its hash.
type ProposalCreated struct {
	ProposalID       string                `json:"proposal_id"`
	Action           engine.ProposalAction `json:"action"`
	Policy           *engine.Policy        `json:"policy,omitempty"`
	ProposerPersonID string                `json:"proposer_person_id"`
	IdempotencyKey   string                `json:"idempotency_key,omitempty"`
}

// ProposalApproved is the payload of a proposal.approved event. Subject is the
// proposal_id. Assertion is the API contract's WebAuthnAssertion wire shape.
type ProposalApproved struct {
	ProposalID   string           `json:"proposal_id"`
	PersonID     string           `json:"person_id"`
	CredentialID string           `json:"credential_id"`
	Digest       string           `json:"digest"`
	Assertion    ReleaseAssertion `json:"assertion"`
}

// ProposalApprovedEvent is a verified proposal.approved payload with its event
// position and time.
type ProposalApprovedEvent struct {
	Seq      int64
	At       time.Time
	Approved ProposalApproved
}

// ProposalApplied is the payload of a proposal.applied event. Subject is the
// proposal_id. PolicyHash is the new policy hash for policy.change (empty
// otherwise); PersonID is the new person id for person.add (empty otherwise).
type ProposalApplied struct {
	ProposalID string `json:"proposal_id"`
	Digest     string `json:"digest"`
	PolicyHash string `json:"policy_hash"`
	PersonID   string `json:"person_id"`
}

// ProposalAppliedEvent is a verified proposal.applied payload with its event
// position and time.
type ProposalAppliedEvent struct {
	Seq     int64
	At      time.Time
	Applied ProposalApplied
}

// AppliedProposalRef is one verified proposal.applied event for an applied
// proposal of a given action type, with its created seq and the subject of the
// immediately preceding person.added event (if any).
type AppliedProposalRef struct {
	ProposalID      string
	CreatedSeq      int64
	Event           ProposalAppliedEvent
	PrevAddedPerson string
}

// ProposalSuperseded is the payload of a proposal.superseded event. Subject
// is the proposal_id.
type ProposalSuperseded struct {
	ProposalID string `json:"proposal_id"`
	Reason     string `json:"reason"`
}

// ProposalSupersededEvent is a verified proposal.superseded payload with its
// event position and time.
type ProposalSupersededEvent struct {
	Seq        int64
	At         time.Time
	Superseded ProposalSuperseded
}

// ValidateProposalID checks prp_ followed by 32 lowercase hex characters.
func ValidateProposalID(id string) error {
	if len(id) != len("prp_")+32 || !strings.HasPrefix(id, "prp_") || !validLowerHex(id[4:], 32) {
		return errors.New("proposal_id must be prp_ followed by 32 lowercase hex characters")
	}
	return nil
}

// ValidateIdempotencyKey checks an optional Idempotency-Key header value.
func ValidateIdempotencyKey(key string) error {
	if len(key) < 1 || len(key) > 128 || !utf8.ValidString(key) {
		return errors.New("idempotency_key must be 1..128 valid UTF-8 bytes")
	}
	for _, r := range key {
		if unicode.IsControl(r) {
			return errors.New("idempotency_key contains a control character")
		}
	}
	return nil
}

func validProposalOrg(org string) bool {
	if len(org) < 1 || len(org) > 255 || !utf8.ValidString(org) {
		return false
	}
	for _, r := range org {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ValidateProposalAction checks that a is a well-formed typed proposal action
// whose digest can be computed, with only the fields of its action type set.
func ValidateProposalAction(a engine.ProposalAction) error {
	switch a.Action {
	case "policy.change", "person.add", "key.enroll", "key.revoke":
	default:
		return fmt.Errorf("action %q is not a proposal action", a.Action)
	}
	if !validProposalOrg(a.Org) {
		return errors.New("org is malformed")
	}
	if !validLowerHex(a.BasePolicyHash, 64) {
		return errors.New("base_policy_hash must be 64 lowercase hex characters")
	}
	if _, err := DecodeCanonicalBase64URL(a.Nonce, 32, 32); err != nil {
		return fmt.Errorf("nonce %v", err)
	}
	if a.AppliesAt < 1 || a.AppliesAt > MaxSafeInteger {
		return errors.New("applies_at is out of range")
	}
	if a.Expires < 1 || a.Expires > MaxSafeInteger {
		return errors.New("expires is out of range")
	}
	switch a.Action {
	case "policy.change":
		if !validLowerHex(a.PolicyHash, 64) {
			return errors.New("policy_hash must be 64 lowercase hex characters")
		}
		if a.GitHubLogin != "" || len(a.Roles) != 0 || a.FirstKey || a.PersonID != "" || a.CredentialID != "" {
			return errors.New("policy.change carries fields of another action type")
		}
	case "person.add":
		if err := ValidateGitHubLogin(a.GitHubLogin); err != nil {
			return err
		}
		if len(a.Roles) < 1 {
			return errors.New("roles must be a non-empty array")
		}
		for i, r := range a.Roles {
			if r != RoleAdmin && r != RoleMember {
				return fmt.Errorf("unknown role %q", r)
			}
			if i > 0 && !(a.Roles[i-1] < r) {
				return errors.New("roles must be sorted and unique")
			}
		}
		if a.PolicyHash != "" || a.PersonID != "" || a.CredentialID != "" {
			return errors.New("person.add carries fields of another action type")
		}
	case "key.enroll":
		if err := ValidatePersonID(a.PersonID); err != nil {
			return err
		}
		if a.PolicyHash != "" || a.GitHubLogin != "" || len(a.Roles) != 0 || a.FirstKey || a.CredentialID != "" {
			return errors.New("key.enroll carries fields of another action type")
		}
	case "key.revoke":
		if _, err := ValidateCredentialID(a.CredentialID); err != nil {
			return err
		}
		if a.PolicyHash != "" || a.GitHubLogin != "" || len(a.Roles) != 0 || a.FirstKey || a.PersonID != "" {
			return errors.New("key.revoke carries fields of another action type")
		}
	}
	if _, err := a.Digest(); err != nil {
		return fmt.Errorf("action digest cannot be computed: %v", err)
	}
	return nil
}

// ValidateProposalCreated validates a proposal.created payload against the
// event org and time. It checks the action shape, the new policy hash binding
// for policy.change, and that the clock bounds follow the event time.
func ValidateProposalCreated(p ProposalCreated, org string, at time.Time) error {
	if err := ValidateProposalID(p.ProposalID); err != nil {
		return err
	}
	if err := ValidateProposalAction(p.Action); err != nil {
		return err
	}
	if p.Action.Org != org {
		return errors.New("action org does not match the event org")
	}
	if p.ProposerPersonID != "" {
		if err := ValidatePersonID(p.ProposerPersonID); err != nil {
			return fmt.Errorf("proposer_person_id: %v", err)
		}
	}
	if p.IdempotencyKey != "" {
		if err := ValidateIdempotencyKey(p.IdempotencyKey); err != nil {
			return err
		}
	}
	if at.IsZero() {
		return errors.New("event time is required")
	}
	if p.Action.Expires <= at.Unix() {
		return errors.New("expires must be after the event time")
	}
	if p.Action.AppliesAt < at.Unix() {
		return errors.New("applies_at must not precede the event time")
	}
	if p.Action.Action == "policy.change" {
		if p.Policy == nil {
			return errors.New("policy.change requires the full new policy")
		}
		if err := engine.ValidatePolicy(*p.Policy); err != nil {
			return fmt.Errorf("new policy: %v", err)
		}
		if got := engine.HashPolicy(*p.Policy); got == "" || got != p.Action.PolicyHash {
			return errors.New("new policy hash does not match the action policy_hash")
		}
	} else if p.Policy != nil {
		return errors.New("policy is present for a non-policy.change action")
	}
	return nil
}

// ValidateProposalClock enforces the server-computed proposal clock against
// the base policy and event time: expires is created_at +
// DefaultProposalLifetime and applies_at is created_at +
// base.ChangeDelay(). It is checked by the writer, projector and verified
// loader so a stored action whose clock fields do not match the base policy
// fails closed.
func ValidateProposalClock(p ProposalCreated, base engine.Policy, at time.Time) error {
	if at.IsZero() {
		return errors.New("event time is required")
	}
	if at.Unix() > MaxSafeInteger-DefaultProposalLifetime {
		return errors.New("created_at is out of range for the proposal lifetime")
	}
	if p.Action.Expires != at.Unix()+DefaultProposalLifetime {
		return errors.New("expires must equal created_at + DefaultProposalLifetime")
	}
	delay := base.ChangeDelay()
	if delay < 0 || delay > engine.MaxDelaySeconds || at.Unix() > MaxSafeInteger-delay {
		return errors.New("base policy change delay is out of range")
	}
	if p.Action.AppliesAt != at.Unix()+delay {
		return errors.New("applies_at must equal created_at + base policy governance change_delay_seconds")
	}
	if p.Action.FirstKey {
		if p.Action.Action != "person.add" {
			return errors.New("first_key is only allowed on person.add")
		}
		if base.AddRounds() != 1 {
			return errors.New("first_key requires a base policy with governance.person_add_rounds 1")
		}
	}
	return nil
}

// ProposalCreated payload decoding helpers.

func decodeProposalPayloadObject(body []byte) (map[string]any, error) {
	env, err := events.Decode(body)
	if err != nil {
		return nil, err
	}
	obj, ok := env.Payload.(map[string]any)
	if !ok {
		return nil, errors.New("payload is not a JSON object")
	}
	return obj, nil
}

func payloadString(obj map[string]any, key string, required bool) (string, bool, error) {
	v, ok := obj[key]
	if !ok {
		if required {
			return "", false, fmt.Errorf("payload missing field %q", key)
		}
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("payload field %q must be a JSON string", key)
	}
	return s, true, nil
}

func payloadInt(obj map[string]any, key string) (int64, error) {
	v, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("payload missing field %q", key)
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("payload field %q must be a JSON integer", key)
	}
	i, err := n.Int64()
	if err != nil {
		return 0, fmt.Errorf("payload field %q must be a JSON integer", key)
	}
	return i, nil
}

func payloadStringSlice(obj map[string]any, key string) ([]string, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("payload missing field %q", key)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("payload field %q must be a JSON array of strings", key)
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("payload field %q must be a JSON array of strings", key)
		}
		out = append(out, s)
	}
	return out, nil
}

func decodeProposalActionObj(v any) (engine.ProposalAction, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return engine.ProposalAction{}, errors.New("action must be a JSON object")
	}
	typ, _, err := payloadString(obj, "action", true)
	if err != nil {
		return engine.ProposalAction{}, fmt.Errorf("action: %w", err)
	}
	org, _, err := payloadString(obj, "org", true)
	if err != nil {
		return engine.ProposalAction{}, err
	}
	base, _, err := payloadString(obj, "base_policy_hash", true)
	if err != nil {
		return engine.ProposalAction{}, err
	}
	appliesAt, err := payloadInt(obj, "applies_at")
	if err != nil {
		return engine.ProposalAction{}, err
	}
	nonce, _, err := payloadString(obj, "nonce", true)
	if err != nil {
		return engine.ProposalAction{}, err
	}
	expires, err := payloadInt(obj, "expires")
	if err != nil {
		return engine.ProposalAction{}, err
	}
	a := engine.ProposalAction{
		Action: typ, Org: org, BasePolicyHash: base, AppliesAt: appliesAt,
		Nonce: nonce, Expires: expires,
	}
	allowed := map[string]bool{
		"action": true, "org": true, "base_policy_hash": true,
		"applies_at": true, "nonce": true, "expires": true,
	}
	switch typ {
	case "policy.change":
		allowed["policy_hash"] = true
		ph, _, err := payloadString(obj, "policy_hash", true)
		if err != nil {
			return engine.ProposalAction{}, err
		}
		a.PolicyHash = ph
	case "person.add":
		allowed["github_login"] = true
		allowed["roles"] = true
		allowed["first_key"] = true
		login, _, err := payloadString(obj, "github_login", true)
		if err != nil {
			return engine.ProposalAction{}, err
		}
		roles, err := payloadStringSlice(obj, "roles")
		if err != nil {
			return engine.ProposalAction{}, err
		}
		a.GitHubLogin = login
		a.Roles = roles
		if raw, ok := obj["first_key"]; ok {
			b, ok := raw.(bool)
			if !ok {
				return engine.ProposalAction{}, errors.New("person.add first_key must be a JSON boolean")
			}
			if !b {
				return engine.ProposalAction{}, errors.New("person.add first_key must be true when present")
			}
			a.FirstKey = true
		}
	case "key.enroll":
		allowed["person_id"] = true
		pid, _, err := payloadString(obj, "person_id", true)
		if err != nil {
			return engine.ProposalAction{}, err
		}
		a.PersonID = pid
	case "key.revoke":
		allowed["credential_id"] = true
		cid, _, err := payloadString(obj, "credential_id", true)
		if err != nil {
			return engine.ProposalAction{}, err
		}
		a.CredentialID = cid
	default:
		return engine.ProposalAction{}, fmt.Errorf("unknown proposal action %q", typ)
	}
	for key := range obj {
		if !allowed[key] {
			return engine.ProposalAction{}, fmt.Errorf("unknown action field %q", key)
		}
	}
	if err := ValidateProposalAction(a); err != nil {
		return engine.ProposalAction{}, err
	}
	return a, nil
}

func decodePolicyObject(v any) (engine.Policy, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return engine.Policy{}, errors.New("policy must be a JSON object")
	}
	raw, err := jcs.Marshal(obj)
	if err != nil {
		return engine.Policy{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p engine.Policy
	if err := dec.Decode(&p); err != nil {
		return engine.Policy{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return engine.Policy{}, errors.New("trailing data after policy")
	}
	return p, nil
}

// DecodeProposalCreated strictly decodes and validates the static fields of a
// proposal.created payload (everything except the event-relative org, base
// existence and clock checks).
func DecodeProposalCreated(body []byte) (ProposalCreated, error) {
	obj, err := decodeProposalPayloadObject(body)
	if err != nil {
		return ProposalCreated{}, err
	}
	allowed := map[string]bool{
		"proposal_id": true, "action": true, "proposer_person_id": true,
		"policy": true, "idempotency_key": true,
	}
	for key := range obj {
		if !allowed[key] {
			return ProposalCreated{}, fmt.Errorf("unknown proposal.created field %q", key)
		}
	}
	proposalID, _, err := payloadString(obj, "proposal_id", true)
	if err != nil {
		return ProposalCreated{}, err
	}
	rawAction, ok := obj["action"]
	if !ok {
		return ProposalCreated{}, errors.New("payload missing field \"action\"")
	}
	action, err := decodeProposalActionObj(rawAction)
	if err != nil {
		return ProposalCreated{}, err
	}
	proposer, _, err := payloadString(obj, "proposer_person_id", true)
	if err != nil {
		return ProposalCreated{}, err
	}
	idem, hasIdem, err := payloadString(obj, "idempotency_key", false)
	if err != nil {
		return ProposalCreated{}, err
	}
	if hasIdem {
		if err := ValidateIdempotencyKey(idem); err != nil {
			return ProposalCreated{}, err
		}
	}
	p := ProposalCreated{
		ProposalID:       proposalID,
		Action:           action,
		ProposerPersonID: proposer,
		IdempotencyKey:   idem,
	}
	rawPolicy, hasPolicy := obj["policy"]
	if action.Action == "policy.change" {
		if !hasPolicy {
			return ProposalCreated{}, errors.New("payload missing field \"policy\"")
		}
		policy, err := decodePolicyObject(rawPolicy)
		if err != nil {
			return ProposalCreated{}, fmt.Errorf("policy: %w", err)
		}
		p.Policy = &policy
	} else if hasPolicy {
		return ProposalCreated{}, errors.New("policy is present for a non-policy.change action")
	}
	if err := ValidateProposalID(proposalID); err != nil {
		return ProposalCreated{}, err
	}
	if proposer != "" {
		if err := ValidatePersonID(proposer); err != nil {
			return ProposalCreated{}, fmt.Errorf("proposer_person_id: %v", err)
		}
	}
	if action.Action == "policy.change" {
		if err := engine.ValidatePolicy(*p.Policy); err != nil {
			return ProposalCreated{}, fmt.Errorf("new policy: %v", err)
		}
		if got := engine.HashPolicy(*p.Policy); got == "" || got != action.PolicyHash {
			return ProposalCreated{}, errors.New("new policy hash does not match the action policy_hash")
		}
	}
	return p, nil
}

// LoadAppliedProposals loads and verifies the proposal.applied events for
// every applied proposal of actionType in org, in applied sequence order, with
// the subject of the event immediately before each proposal.applied when it is
// a person.added event. Any malformed or tampered row fails closed with
// ErrInvalid.
func LoadAppliedProposals(ctx context.Context, tx pgx.Tx, org, actionType string) ([]AppliedProposalRef, error) {
	rows, err := tx.Query(ctx, `
		SELECT p.proposal_id, p.created_seq,
		       e.org_id, e.seq, e.at, e.type, e.actor, e.subject, e.writer, e.body, e.prev_hash, e.hash,
		       COALESCE((
		           SELECT a.subject FROM public.events a
		           WHERE a.org_id = e.org_id AND a.seq = e.seq - 1 AND a.type = $3
		       ), '') AS prev_added_person
		FROM public.proposals p
		JOIN public.events e
		  ON e.org_id = p.org_id AND e.subject = p.proposal_id AND e.type = $4
		WHERE p.org_id = $1 AND p.action_type = $2 AND p.status = 'applied'
		ORDER BY p.applied_seq ASC`,
		org, actionType, TypePersonAdded, TypeProposalApplied)
	if err != nil {
		return nil, fmt.Errorf("facts: load applied %s proposals: %w", actionType, err)
	}
	defer rows.Close()
	var out []AppliedProposalRef
	for rows.Next() {
		var proposalID, prevAdded string
		var createdSeq int64
		var row queries.Event
		if err := rows.Scan(
			&proposalID, &createdSeq,
			&row.OrgID, &row.Seq, &row.At, &row.Type, &row.Actor, &row.Subject,
			&row.Writer, &row.Body, &row.PrevHash, &row.Hash,
			&prevAdded,
		); err != nil {
			return nil, fmt.Errorf("facts: scan applied %s proposal: %w", actionType, err)
		}
		if err := verifyRow(row, org, TypeProposalApplied, proposalID, WriterApp); err != nil {
			return nil, fmt.Errorf("facts: proposal.applied seq %d: %w", row.Seq, err)
		}
		p, err := DecodeProposalApplied(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: facts: proposal.applied seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if p.ProposalID != proposalID {
			return nil, fmt.Errorf("%w: facts: proposal.applied seq %d proposal_id does not match subject", ErrInvalid, row.Seq)
		}
		out = append(out, AppliedProposalRef{
			ProposalID:      proposalID,
			CreatedSeq:      createdSeq,
			Event:           ProposalAppliedEvent{Seq: row.Seq, At: row.At.UTC(), Applied: p},
			PrevAddedPerson: prevAdded,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("facts: read applied %s proposals: %w", actionType, err)
	}
	return out, nil
}

// LoadProposalCreated loads and verifies the proposal.created event at seq for
// proposalID. It returns the payload and event time. Any hash, writer,
// copied-column, strict payload, org, clock, base-policy existence or policy
// hash mismatch fails closed.
func LoadProposalCreated(ctx context.Context, tx pgx.Tx, org, proposalID string, seq int64) (ProposalCreated, time.Time, error) {
	row, err := queries.New(tx).GetEvent(ctx, queries.GetEventParams{OrgID: org, Seq: seq})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: proposal.created seq %d not found", ErrInvalid, seq)
		}
		return ProposalCreated{}, time.Time{}, fmt.Errorf("facts: load proposal.created seq %d: %w", seq, err)
	}
	if row.Type != TypeProposalCreated || row.Subject != proposalID {
		return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: seq %d is not a proposal.created for %s", ErrInvalid, seq, proposalID)
	}
	if err := verifyRow(row, org, TypeProposalCreated, proposalID, WriterApp); err != nil {
		return ProposalCreated{}, time.Time{}, fmt.Errorf("facts: proposal.created seq %d: %w", seq, err)
	}
	p, err := DecodeProposalCreated(row.Body)
	if err != nil {
		return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: facts: proposal.created seq %d payload: %v", ErrInvalid, seq, err)
	}
	if p.ProposalID != proposalID {
		return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: facts: proposal.created seq %d proposal_id does not match subject", ErrInvalid, seq)
	}
	if err := ValidateProposalCreated(p, org, row.At.UTC()); err != nil {
		return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: facts: proposal.created seq %d payload: %v", ErrInvalid, seq, err)
	}
	basePolicy, err := PolicyByHash(ctx, tx, org, p.Action.BasePolicyHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: facts: proposal.created base policy %s does not exist", ErrInvalid, p.Action.BasePolicyHash)
		}
		return ProposalCreated{}, time.Time{}, fmt.Errorf("facts: proposal.created base policy: %w", err)
	}
	if err := ValidateProposalClock(p, basePolicy, row.At.UTC()); err != nil {
		return ProposalCreated{}, time.Time{}, fmt.Errorf("%w: facts: proposal.created seq %d clock: %v", ErrInvalid, seq, err)
	}
	return p, row.At.UTC(), nil
}

// ValidateProposalApproved validates a proposal.approved payload.
func ValidateProposalApproved(p ProposalApproved) error {
	if err := ValidateProposalID(p.ProposalID); err != nil {
		return err
	}
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if _, err := ValidateCredentialID(p.CredentialID); err != nil {
		return err
	}
	if _, err := DecodeCanonicalBase64URL(p.Digest, 32, 32); err != nil {
		return fmt.Errorf("digest %v", err)
	}
	raw, err := jcs.Marshal(p.Assertion)
	if err != nil {
		return fmt.Errorf("assertion: %v", err)
	}
	if _, err := DecodeReleaseAssertion(raw); err != nil {
		return fmt.Errorf("assertion: %v", err)
	}
	if p.Assertion.CredentialID != p.CredentialID {
		return errors.New("assertion credential_id does not match credential_id")
	}
	return nil
}

// DecodeProposalApproved strictly decodes and validates a proposal.approved
// payload.
func DecodeProposalApproved(body []byte) (ProposalApproved, error) {
	obj, err := decodeProposalPayloadObject(body)
	if err != nil {
		return ProposalApproved{}, err
	}
	required := []string{"proposal_id", "person_id", "credential_id", "digest", "assertion"}
	if len(obj) != len(required) {
		return ProposalApproved{}, fmt.Errorf("payload has %d fields, want exactly %d", len(obj), len(required))
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return ProposalApproved{}, fmt.Errorf("payload missing field %q", key)
		}
	}
	proposalID, _, err := payloadString(obj, "proposal_id", true)
	if err != nil {
		return ProposalApproved{}, err
	}
	personID, _, err := payloadString(obj, "person_id", true)
	if err != nil {
		return ProposalApproved{}, err
	}
	credentialID, _, err := payloadString(obj, "credential_id", true)
	if err != nil {
		return ProposalApproved{}, err
	}
	digest, _, err := payloadString(obj, "digest", true)
	if err != nil {
		return ProposalApproved{}, err
	}
	rawAssertion, ok := obj["assertion"].(map[string]any)
	if !ok {
		return ProposalApproved{}, errors.New("payload field \"assertion\" must be a JSON object")
	}
	raw, err := jcs.Marshal(rawAssertion)
	if err != nil {
		return ProposalApproved{}, fmt.Errorf("assertion: %v", err)
	}
	assertion, err := DecodeReleaseAssertion(raw)
	if err != nil {
		return ProposalApproved{}, fmt.Errorf("assertion: %v", err)
	}
	p := ProposalApproved{
		ProposalID: proposalID, PersonID: personID, CredentialID: credentialID,
		Digest: digest, Assertion: assertion,
	}
	if err := ValidateProposalApproved(p); err != nil {
		return ProposalApproved{}, err
	}
	return p, nil
}

// LoadProposalApproveds loads and verifies every proposal.approved event for
// proposalID in log order.
func LoadProposalApproveds(ctx context.Context, tx pgx.Tx, org, proposalID string) ([]ProposalApprovedEvent, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeProposalApproved,
		Subject: proposalID,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load proposal.approved: %w", err)
	}
	out := make([]ProposalApprovedEvent, 0, len(rows))
	for _, row := range rows {
		if err := verifyRow(row, org, TypeProposalApproved, proposalID, WriterApp); err != nil {
			return nil, fmt.Errorf("facts: proposal.approved seq %d: %w", row.Seq, err)
		}
		p, err := DecodeProposalApproved(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: facts: proposal.approved seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if p.ProposalID != proposalID {
			return nil, fmt.Errorf("%w: facts: proposal.approved seq %d proposal_id does not match subject", ErrInvalid, row.Seq)
		}
		out = append(out, ProposalApprovedEvent{Seq: row.Seq, At: row.At.UTC(), Approved: p})
	}
	return out, nil
}

// ValidateProposalApplied validates a proposal.applied payload.
func ValidateProposalApplied(p ProposalApplied) error {
	if err := ValidateProposalID(p.ProposalID); err != nil {
		return err
	}
	if _, err := DecodeCanonicalBase64URL(p.Digest, 32, 32); err != nil {
		return fmt.Errorf("digest %v", err)
	}
	if p.PolicyHash != "" {
		if !validLowerHex(p.PolicyHash, 64) {
			return errors.New("policy_hash must be empty or 64 lowercase hex characters")
		}
	}
	if p.PersonID != "" {
		if err := ValidatePersonID(p.PersonID); err != nil {
			return fmt.Errorf("person_id: %v", err)
		}
	}
	if p.PolicyHash != "" && p.PersonID != "" {
		return errors.New("policy_hash and person_id are mutually exclusive")
	}
	return nil
}

// DecodeProposalApplied strictly decodes and validates a proposal.applied
// payload.
func DecodeProposalApplied(body []byte) (ProposalApplied, error) {
	obj, err := decodeProposalPayloadObject(body)
	if err != nil {
		return ProposalApplied{}, err
	}
	required := []string{"proposal_id", "digest", "policy_hash", "person_id"}
	if len(obj) != len(required) {
		return ProposalApplied{}, fmt.Errorf("payload has %d fields, want exactly %d", len(obj), len(required))
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return ProposalApplied{}, fmt.Errorf("payload missing field %q", key)
		}
	}
	proposalID, _, err := payloadString(obj, "proposal_id", true)
	if err != nil {
		return ProposalApplied{}, err
	}
	digest, _, err := payloadString(obj, "digest", true)
	if err != nil {
		return ProposalApplied{}, err
	}
	policyHash, _, err := payloadString(obj, "policy_hash", true)
	if err != nil {
		return ProposalApplied{}, err
	}
	personID, _, err := payloadString(obj, "person_id", true)
	if err != nil {
		return ProposalApplied{}, err
	}
	p := ProposalApplied{ProposalID: proposalID, Digest: digest, PolicyHash: policyHash, PersonID: personID}
	if err := ValidateProposalApplied(p); err != nil {
		return ProposalApplied{}, err
	}
	return p, nil
}

// LatestProposalApplied loads and verifies the single proposal.applied event
// for proposalID. It returns ErrNotFound when none exists and ErrInvalid when
// more than one exists.
func LatestProposalApplied(ctx context.Context, tx pgx.Tx, org, proposalID string) (ProposalAppliedEvent, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeProposalApplied,
		Subject: proposalID,
	})
	if err != nil {
		return ProposalAppliedEvent{}, fmt.Errorf("facts: load proposal.applied: %w", err)
	}
	if len(rows) == 0 {
		return ProposalAppliedEvent{}, fmt.Errorf("proposal.applied %q: %w", proposalID, ErrNotFound)
	}
	if len(rows) > 1 {
		return ProposalAppliedEvent{}, fmt.Errorf("%w: facts: proposal %q has more than one proposal.applied", ErrInvalid, proposalID)
	}
	row := rows[0]
	if err := verifyRow(row, org, TypeProposalApplied, proposalID, WriterApp); err != nil {
		return ProposalAppliedEvent{}, fmt.Errorf("facts: proposal.applied seq %d: %w", row.Seq, err)
	}
	p, err := DecodeProposalApplied(row.Body)
	if err != nil {
		return ProposalAppliedEvent{}, fmt.Errorf("%w: facts: proposal.applied seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.ProposalID != proposalID {
		return ProposalAppliedEvent{}, fmt.Errorf("%w: facts: proposal.applied seq %d proposal_id does not match subject", ErrInvalid, row.Seq)
	}
	return ProposalAppliedEvent{Seq: row.Seq, At: row.At.UTC(), Applied: p}, nil
}

// ValidateProposalSuperseded validates a proposal.superseded payload.
func ValidateProposalSuperseded(p ProposalSuperseded) error {
	if err := ValidateProposalID(p.ProposalID); err != nil {
		return err
	}
	if p.Reason != SupersededStaleBase && p.Reason != SupersededPrecondition {
		return errors.New("superseded reason is not stale_base or precondition")
	}
	return nil
}

// DecodeProposalSuperseded strictly decodes and validates a
// proposal.superseded payload.
func DecodeProposalSuperseded(body []byte) (ProposalSuperseded, error) {
	obj, err := decodeProposalPayloadObject(body)
	if err != nil {
		return ProposalSuperseded{}, err
	}
	if len(obj) != 2 {
		return ProposalSuperseded{}, fmt.Errorf("payload has %d fields, want exactly 2", len(obj))
	}
	proposalID, _, err := payloadString(obj, "proposal_id", true)
	if err != nil {
		return ProposalSuperseded{}, err
	}
	reason, _, err := payloadString(obj, "reason", true)
	if err != nil {
		return ProposalSuperseded{}, err
	}
	p := ProposalSuperseded{ProposalID: proposalID, Reason: reason}
	if err := ValidateProposalSuperseded(p); err != nil {
		return ProposalSuperseded{}, err
	}
	return p, nil
}

// LatestProposalSuperseded loads and verifies the single proposal.superseded
// event for proposalID. It returns ErrNotFound when none exists and ErrInvalid
// when more than one exists.
func LatestProposalSuperseded(ctx context.Context, tx pgx.Tx, org, proposalID string) (ProposalSupersededEvent, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeProposalSuperseded,
		Subject: proposalID,
	})
	if err != nil {
		return ProposalSupersededEvent{}, fmt.Errorf("facts: load proposal.superseded: %w", err)
	}
	if len(rows) == 0 {
		return ProposalSupersededEvent{}, fmt.Errorf("proposal.superseded %q: %w", proposalID, ErrNotFound)
	}
	if len(rows) > 1 {
		return ProposalSupersededEvent{}, fmt.Errorf("%w: facts: proposal %q has more than one proposal.superseded", ErrInvalid, proposalID)
	}
	row := rows[0]
	if err := verifyRow(row, org, TypeProposalSuperseded, proposalID, WriterApp); err != nil {
		return ProposalSupersededEvent{}, fmt.Errorf("facts: proposal.superseded seq %d: %w", row.Seq, err)
	}
	p, err := DecodeProposalSuperseded(row.Body)
	if err != nil {
		return ProposalSupersededEvent{}, fmt.Errorf("%w: facts: proposal.superseded seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.ProposalID != proposalID {
		return ProposalSupersededEvent{}, fmt.Errorf("%w: facts: proposal.superseded seq %d proposal_id does not match subject", ErrInvalid, row.Seq)
	}
	return ProposalSupersededEvent{Seq: row.Seq, At: row.At.UTC(), Superseded: p}, nil
}

// PersonsWithRole loads the verified roster and returns sorted person ids
// whose current roles include role. It cross-checks the persons and
// person_access projection rows; any mismatch fails closed with ErrInvalid.
func PersonsWithRole(ctx context.Context, tx pgx.Tx, org, role string) ([]string, error) {
	roster, err := LoadRoster(ctx, tx, org, 0)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(roster.People))
	for _, id := range roster.PersonIDs() {
		if roster.People[id].HasRole(role) {
			out = append(out, id)
		}
	}
	return out, nil
}
