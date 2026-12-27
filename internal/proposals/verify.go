package proposals

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

// VerifiedApproval is one cryptographically verified proposal.approved event
// with the credential facts and event position from the log.
type VerifiedApproval struct {
	PersonID     string
	CredentialID string
	SignedAt     time.Time
	Seq          int64
	Approved     facts.ProposalApproved
}

// Verified is a proposal rebuilt and checked from its verified facts and
// projections, with every approval cryptographically verified and checked
// against the proposal's base policy.
type Verified struct {
	Row            queries.Proposal
	Created        facts.ProposalCreated
	CreatedAt      time.Time
	Action         engine.ProposalAction
	Policy         *engine.Policy
	Digest         string
	DigestBytes    [32]byte
	ActionBody     []byte
	ActionHash     string
	BasePolicy     engine.Policy
	Admins         []string
	QuorumRequired int
	Approvals      []VerifiedApproval
	ApprovedPeople int
	ApprovedSet    map[string]bool
	Applied        *facts.ProposalAppliedEvent
	Superseded     *facts.ProposalSupersededEvent
	LatestPolicy   string
	BaseStale      bool
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: proposals: %s", facts.ErrInvalid, fmt.Sprintf(format, args...))
}

// verifyContext shares verified roster snapshots, credential states and
// policy lookups across a batch of LoadVerified-style checks in one
// transaction. A nil rosterHistory falls back to facts.LoadRoster for each
// snapshot.
type verifyContext struct {
	rosterAt    rosterAtFunc
	rosterCache map[int64]facts.Roster
	credStates  map[string]facts.CredentialState
	policies    map[string]engine.Policy
	latestHash  string
	latestSet   bool
}

func newVerifyContext(history *facts.RosterHistory) *verifyContext {
	vc := &verifyContext{
		rosterCache: map[int64]facts.Roster{},
		credStates:  map[string]facts.CredentialState{},
		policies:    map[string]engine.Policy{},
	}
	if history == nil {
		vc.rosterAt = facts.LoadRoster
		return vc
	}
	vc.rosterAt = func(ctx context.Context, tx pgx.Tx, org string, maxSeq int64) (facts.Roster, error) {
		if r, ok := vc.rosterCache[maxSeq]; ok {
			return r, nil
		}
		r, err := history.At(maxSeq)
		if err != nil {
			return facts.Roster{}, err
		}
		vc.rosterCache[maxSeq] = r
		return r, nil
	}
	return vc
}

func (vc *verifyContext) policyByHash(ctx context.Context, tx pgx.Tx, org, hash string) (engine.Policy, error) {
	if p, ok := vc.policies[hash]; ok {
		return p, nil
	}
	p, err := facts.PolicyByHash(ctx, tx, org, hash)
	if err != nil {
		return engine.Policy{}, err
	}
	vc.policies[hash] = p
	return p, nil
}

func (vc *verifyContext) credentialState(ctx context.Context, tx pgx.Tx, org, credentialID string) (facts.CredentialState, error) {
	if st, ok := vc.credStates[credentialID]; ok {
		return st, nil
	}
	st, err := facts.LoadCredentialState(ctx, tx, org, credentialID)
	if err != nil {
		return facts.CredentialState{}, err
	}
	vc.credStates[credentialID] = st
	return st, nil
}

// LoadVerified loads proposalID in org from the verified event facts and
// cross-checks the proposals and proposal_approvals projections. Any missing,
// tampered or inconsistent row fails closed with facts.ErrInvalid. A missing
// proposal returns facts.ErrNotFound.
func LoadVerified(ctx context.Context, tx pgx.Tx, org, proposalID string) (Verified, error) {
	return loadVerifiedWith(ctx, tx, org, proposalID, newVerifyContext(nil))
}

func loadVerifiedWith(ctx context.Context, tx pgx.Tx, org, proposalID string, vc *verifyContext) (Verified, error) {
	if err := facts.ValidateProposalID(proposalID); err != nil {
		return Verified{}, invalidf("%v", err)
	}
	q := queries.New(tx)
	row, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: org, ProposalID: proposalID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Verified{}, fmt.Errorf("proposal %s: %w", proposalID, facts.ErrNotFound)
		}
		return Verified{}, fmt.Errorf("proposals: load proposal %s: %w", proposalID, err)
	}
	created, createdAt, err := facts.LoadProposalCreated(ctx, tx, org, proposalID, row.CreatedSeq)
	if err != nil {
		return Verified{}, err
	}
	if created.ProposalID != proposalID || created.Action.Org != org {
		return Verified{}, invalidf("proposal.created org or id mismatch")
	}
	if !createdAt.Equal(row.CreatedAt.UTC()) {
		return Verified{}, invalidf("proposal row created_at does not match event time")
	}
	actionBody, err := jcs.Marshal(created.Action)
	if err != nil {
		return Verified{}, invalidf("action bytes: %v", err)
	}
	sum := sha256.Sum256(actionBody)
	digest := base64.RawURLEncoding.EncodeToString(sum[:])
	actionHash := hex.EncodeToString(sum[:])
	rowIdem := ""
	if row.IdempotencyKey.Valid {
		rowIdem = row.IdempotencyKey.String
	}
	if !bytes.Equal(actionBody, row.ActionBody) ||
		row.ActionHash != actionHash || row.Digest != digest ||
		row.ActionType != created.Action.Action ||
		row.BasePolicyHash != created.Action.BasePolicyHash ||
		row.PolicyHash != created.Action.PolicyHash ||
		row.AppliesAt != created.Action.AppliesAt ||
		row.ExpiresAt != created.Action.Expires ||
		row.ProposerPersonID != created.ProposerPersonID ||
		rowIdem != created.IdempotencyKey {
		return Verified{}, invalidf("proposal row does not match proposal.created fact")
	}
	basePolicy, err := vc.policyByHash(ctx, tx, org, created.Action.BasePolicyHash)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return Verified{}, invalidf("base policy: %v", err)
		}
		return Verified{}, fmt.Errorf("proposals: load base policy: %w", err)
	}
	if created.Policy != nil {
		if _, _, err := effectiveAdminsWith(ctx, tx, org, *created.Policy, row.CreatedSeq, vc.rosterAt); err != nil {
			return Verified{}, invalidf("new policy admins: %v", err)
		}
	}
	admins, quorum, err := effectiveAdminsWith(ctx, tx, org, basePolicy, row.CreatedSeq, vc.rosterAt)
	if err != nil {
		return Verified{}, err
	}
	if row.QuorumRequired != int64(quorum) {
		return Verified{}, invalidf("proposal quorum_required does not match base policy")
	}
	approvalEvents, err := facts.LoadProposalApproveds(ctx, tx, org, proposalID)
	if err != nil {
		return Verified{}, err
	}
	if err := checkApprovalProjection(ctx, q, org, proposalID, approvalEvents); err != nil {
		return Verified{}, err
	}
	v := Verified{
		Row: row, Created: created, CreatedAt: createdAt, Action: created.Action,
		Policy: created.Policy, Digest: digest, DigestBytes: sum,
		ActionBody: actionBody, ActionHash: actionHash,
		BasePolicy: basePolicy, Admins: admins, QuorumRequired: quorum,
		ApprovedSet: map[string]bool{},
	}
	for _, ev := range approvalEvents {
		va, err := verifyStoredApproval(ctx, tx, org, proposalID, v, ev, vc)
		if err != nil {
			return Verified{}, err
		}
		v.Approvals = append(v.Approvals, va)
		v.ApprovedSet[va.PersonID] = true
	}
	v.ApprovedPeople = len(v.ApprovedSet)

	if a, err := facts.LatestProposalApplied(ctx, tx, org, proposalID); err == nil {
		v.Applied = &a
	} else if !errors.Is(err, facts.ErrNotFound) {
		return Verified{}, err
	}
	if s, err := facts.LatestProposalSuperseded(ctx, tx, org, proposalID); err == nil {
		v.Superseded = &s
	} else if !errors.Is(err, facts.ErrNotFound) {
		return Verified{}, err
	}
	if v.Applied != nil && v.Superseded != nil {
		return Verified{}, invalidf("proposal has both applied and superseded events")
	}
	if v.Applied != nil {
		if err := validateApplied(ctx, tx, org, v, *v.Applied, vc); err != nil {
			return Verified{}, err
		}
	}
	if v.Applied != nil && v.ApprovedPeople < v.QuorumRequired {
		return Verified{}, invalidf("applied proposal has fewer approvals than quorum")
	}
	if err := checkRowStatus(v); err != nil {
		return Verified{}, err
	}
	latestHash := vc.latestHash
	if !vc.latestSet {
		var err error
		_, latestHash, err = facts.LatestPolicy(ctx, tx, org)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrInvalid) {
				return Verified{}, invalidf("latest policy: %v", err)
			}
			return Verified{}, fmt.Errorf("proposals: load latest policy: %w", err)
		}
		vc.latestHash = latestHash
		vc.latestSet = true
	}
	v.LatestPolicy = latestHash
	v.BaseStale = latestHash != v.Row.BasePolicyHash
	return v, nil
}

func checkApprovalProjection(ctx context.Context, q *queries.Queries, org, proposalID string, events []facts.ProposalApprovedEvent) error {
	rows, err := q.ListProposalApprovals(ctx, queries.ListProposalApprovalsParams{OrgID: org, ProposalID: proposalID})
	if err != nil {
		return fmt.Errorf("proposals: list proposal approvals: %w", err)
	}
	if len(rows) != len(events) {
		return invalidf("proposal_approvals rows %d do not match approved events %d", len(rows), len(events))
	}
	for i, row := range rows {
		ev := events[i]
		if row.Seq != ev.Seq || row.PersonID != ev.Approved.PersonID ||
			row.CredentialID != ev.Approved.CredentialID || row.Digest != ev.Approved.Digest ||
			!row.SignedAt.UTC().Equal(ev.At.UTC()) {
			return invalidf("proposal_approvals row seq %d does not match proposal.approved fact", row.Seq)
		}
	}
	return nil
}

func checkRowStatus(v Verified) error {
	row := v.Row
	switch {
	case v.Applied != nil:
		if row.Status != "applied" {
			return invalidf("proposal status %q does not match applied event", row.Status)
		}
		if !row.AppliedSeq.Valid || row.AppliedSeq.Int64 != v.Applied.Seq ||
			!row.AppliedAt.Valid || !row.AppliedAt.Time.UTC().Equal(v.Applied.At.UTC()) {
			return invalidf("proposal applied columns do not match proposal.applied fact")
		}
		if row.SupersededSeq.Valid || row.SupersededAt.Valid || row.SupersededReason.Valid {
			return invalidf("applied proposal carries superseded columns")
		}
	case v.Superseded != nil:
		if row.Status != "superseded" {
			return invalidf("proposal status %q does not match superseded event", row.Status)
		}
		if !row.SupersededSeq.Valid || row.SupersededSeq.Int64 != v.Superseded.Seq ||
			!row.SupersededAt.Valid || !row.SupersededAt.Time.UTC().Equal(v.Superseded.At.UTC()) ||
			!row.SupersededReason.Valid || row.SupersededReason.String != v.Superseded.Superseded.Reason {
			return invalidf("proposal superseded columns do not match proposal.superseded fact")
		}
		if row.AppliedSeq.Valid || row.AppliedAt.Valid {
			return invalidf("superseded proposal carries applied columns")
		}
	default:
		if row.AppliedSeq.Valid || row.AppliedAt.Valid || row.SupersededSeq.Valid || row.SupersededAt.Valid || row.SupersededReason.Valid {
			return invalidf("open proposal carries closed columns")
		}
		want := "pending"
		if v.ApprovedPeople >= v.QuorumRequired {
			want = "approved"
		}
		if row.Status != want {
			return invalidf("proposal status %q does not match approvals", row.Status)
		}
	}
	return nil
}

func validateApplied(ctx context.Context, tx pgx.Tx, org string, v Verified, ev facts.ProposalAppliedEvent, vc *verifyContext) error {
	if ev.Applied.ProposalID != v.Row.ProposalID || ev.Applied.Digest != v.Row.Digest {
		return invalidf("proposal.applied does not bind the proposal id and digest")
	}
	if ev.Seq <= v.Row.CreatedSeq {
		return invalidf("proposal.applied seq does not follow proposal.created")
	}
	if ev.At.Unix() < v.Action.AppliesAt {
		return invalidf("proposal.applied precedes applies_at")
	}
	switch v.Action.Action {
	case "policy.change":
		if ev.Applied.PolicyHash != v.Action.PolicyHash || ev.Applied.PersonID != "" {
			return invalidf("proposal.applied policy_hash does not match the action")
		}
		if v.Policy == nil || engine.HashPolicy(*v.Policy) != ev.Applied.PolicyHash {
			return invalidf("policy.change applied without its new policy")
		}
		if _, err := facts.PolicyByHash(ctx, tx, org, ev.Applied.PolicyHash); err != nil {
			return invalidf("policy.change new policy.version is missing: %v", err)
		}
	case "person.add":
		if ev.Applied.PolicyHash != "" || ev.Applied.PersonID == "" {
			return invalidf("proposal.applied person_id is missing for person.add")
		}
		roster, err := vc.rosterAt(ctx, tx, org, ev.Seq)
		if err != nil {
			return invalidf("person.add roster facts: %v", err)
		}
		match, ok := roster.People[ev.Applied.PersonID]
		if !ok {
			return invalidf("person.add new person.added is missing")
		}
		if match.AddedSeq <= v.Row.CreatedSeq || match.AddedSeq >= ev.Seq {
			return invalidf("person.add person.added seq %d is outside the applied proposal range", match.AddedSeq)
		}
		if match.AddedVersion != 0 || !slices.Equal(match.LegacyRoles, v.Action.Roles) {
			return invalidf("person.add person.added roles do not match the signed action roles")
		}
	case "key.revoke":
		if ev.Applied.PolicyHash != "" || ev.Applied.PersonID != "" {
			return invalidf("proposal.applied has unexpected effect for key.revoke")
		}
		state, err := vc.credentialState(ctx, tx, org, v.Action.CredentialID)
		if err != nil {
			return invalidf("key.revoke revoked credential facts: %v", err)
		}
		if !state.Revoked {
			return invalidf("key.revoke applied without credential.revoked")
		}
	case "key.enroll":
		if ev.Applied.PolicyHash != "" || ev.Applied.PersonID != "" {
			return invalidf("proposal.applied has unexpected effect for key.enroll")
		}
	default:
		return invalidf("unknown action type %q", v.Action.Action)
	}
	return nil
}

func verifyStoredApproval(ctx context.Context, tx pgx.Tx, org, proposalID string, v Verified, ev facts.ProposalApprovedEvent, vc *verifyContext) (VerifiedApproval, error) {
	p := ev.Approved
	if ev.At.IsZero() {
		return VerifiedApproval{}, invalidf("proposal.approved seq %d has no event time", ev.Seq)
	}
	if ev.At.Unix() > v.Action.Expires {
		return VerifiedApproval{}, invalidf("proposal.approved seq %d is after expires", ev.Seq)
	}
	if p.Digest != v.Digest {
		return VerifiedApproval{}, invalidf("proposal.approved seq %d digest mismatch", ev.Seq)
	}
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		return VerifiedApproval{}, invalidf("gate.rp_configured: %v", err)
	}
	decoded := p.Assertion
	credID, err := facts.DecodeCanonicalBase64URL(decoded.CredentialID, 1, 1023)
	if err != nil {
		return VerifiedApproval{}, invalidf("approval credential_id: %v", err)
	}
	authData, err := facts.DecodeCanonicalBase64URL(decoded.AuthenticatorData, 1, 4096)
	if err != nil {
		return VerifiedApproval{}, invalidf("approval authenticator_data: %v", err)
	}
	clientData, err := facts.DecodeCanonicalBase64URL(decoded.ClientDataJSON, 1, 8192)
	if err != nil {
		return VerifiedApproval{}, invalidf("approval client_data_json: %v", err)
	}
	signature, err := facts.DecodeCanonicalBase64URL(decoded.Signature, 1, 1024)
	if err != nil {
		return VerifiedApproval{}, invalidf("approval signature: %v", err)
	}
	var userHandle []byte
	if decoded.UserHandle != "" {
		userHandle, err = facts.DecodeCanonicalBase64URL(decoded.UserHandle, 1, 1024)
		if err != nil {
			return VerifiedApproval{}, invalidf("approval user_handle: %v", err)
		}
	}
	state, err := vc.credentialState(ctx, tx, org, p.CredentialID)
	if err != nil {
		return VerifiedApproval{}, invalidf("approval credential state: %v", err)
	}
	if state.Revoked && state.RevokedSeq < ev.Seq {
		return VerifiedApproval{}, invalidf("approval credential was revoked before approval")
	}
	enrolled := state.Enrolled
	if enrolled.PersonID != p.PersonID {
		return VerifiedApproval{}, invalidf("approval person does not match credential enrollment")
	}
	var matches int
	var baseline uint32
	var match facts.CredentialAssertedEvent
	prev := uint32(0)
	for _, entry := range state.Assertions {
		ap := entry.Payload
		if ap.Nonce == v.Action.Nonce && ap.Purpose == facts.PurposeProposal && ap.Action == proposalID {
			matches++
			if matches == 1 {
				baseline = prev
				match = entry
			}
		}
		prev = uint32(ap.SignCount)
	}
	if matches != 1 {
		return VerifiedApproval{}, invalidf("approval needs exactly one matching credential.asserted entry, found %d", matches)
	}
	if match.Seq >= ev.Seq {
		return VerifiedApproval{}, invalidf("approval credential.asserted does not precede proposal.approved")
	}
	spki, err := facts.DecodeCanonicalBase64URL(enrolled.PublicKey, 1, 1024)
	if err != nil {
		return VerifiedApproval{}, invalidf("enrolled public_key: %v", err)
	}
	res, err := webauthn.VerifyAssertion(
		webauthn.Credential{
			ID:             credID,
			Alg:            webauthn.Alg(enrolled.Alg),
			PublicKey:      spki,
			BackupEligible: enrolled.BackupEligible,
			SignCount:      baseline,
		},
		webauthn.Expect{RPID: rp.RPID, Origin: rp.Origin, Challenge: v.DigestBytes},
		webauthn.Assertion{
			CredentialID:      credID,
			AuthenticatorData: authData,
			ClientDataJSON:    clientData,
			Signature:         signature,
			UserHandle:        userHandle,
		},
	)
	if err != nil {
		return VerifiedApproval{}, invalidf("approval assertion verification: %v", err)
	}
	if int64(res.SignCount) != match.Payload.SignCount {
		return VerifiedApproval{}, invalidf("approval sign_count does not match credential.asserted")
	}
	if !res.UserVerified {
		return VerifiedApproval{}, invalidf("approval is not user verified")
	}
	if err := CheckApprover(v, enrolled, ev.At); err != nil {
		return VerifiedApproval{}, invalidf("%v", err)
	}
	return VerifiedApproval{
		PersonID: p.PersonID, CredentialID: p.CredentialID,
		SignedAt: ev.At.UTC(), Seq: ev.Seq, Approved: p,
	}, nil
}
