package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

const (
	proposalCursorPrefix = "proposals.v1."
	defaultProposalLimit = 50
	maxProposalLimit     = 100
)

// ListProposalsParams are the validated inputs to ListProposals. Limit must be
// 1..100; the HTTP layer applies the default of 50 before calling.
type ListProposalsParams struct {
	Limit  int
	Cursor string
	Status string
}

func encodeProposalCursor(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(proposalCursorPrefix + strconv.FormatInt(seq, 10)))
}

func decodeProposalCursor(raw string) (int64, error) {
	if raw == "" {
		return 0, ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, ErrInvalidCursor
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return 0, ErrInvalidCursor
	}
	s := string(decoded)
	if !strings.HasPrefix(s, proposalCursorPrefix) {
		return 0, ErrInvalidCursor
	}
	digits := strings.TrimPrefix(s, proposalCursorPrefix)
	if digits == "" {
		return 0, ErrInvalidCursor
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, ErrInvalidCursor
		}
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, ErrInvalidCursor
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n < 1 {
		return 0, ErrInvalidCursor
	}
	return n, nil
}

func mapProposalLoadError(err error) error {
	switch {
	case errors.Is(err, facts.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, facts.ErrInvalid):
		return ErrChainInvalid
	default:
		return fmt.Errorf("api: load proposal: %w", err)
	}
}

func proposalActionFromEngine(a engine.ProposalAction) (apigen.ProposalAction, error) {
	raw, err := json.Marshal(a)
	if err != nil {
		return apigen.ProposalAction{}, err
	}
	var out apigen.ProposalAction
	if err := out.UnmarshalJSON(raw); err != nil {
		return apigen.ProposalAction{}, err
	}
	return out, nil
}

func proposalViewCore(v proposals.Verified, now time.Time) (apigen.Proposal, error) {
	action, err := proposalActionFromEngine(v.Action)
	if err != nil {
		return apigen.Proposal{}, ErrChainInvalid
	}
	effect, err := proposalEffect(v)
	if err != nil {
		return apigen.Proposal{}, err
	}
	status := apigen.ProposalStatusPending
	switch {
	case v.Applied != nil:
		status = apigen.ProposalStatusApplied
	case v.Rejected != nil:
		status = apigen.ProposalStatusRejected
	case v.Superseded != nil:
		status = apigen.ProposalStatusSuperseded
	case v.BaseStale:
		status = apigen.ProposalStatusSuperseded
	case v.Row.Status == "approved" || v.ApprovedPeople >= v.QuorumRequired:
		status = apigen.ProposalStatusApproved
	case now.Unix() > v.Action.Expires:
		status = apigen.ProposalStatusExpired
	}
	approvals := make([]apigen.Approval, 0, len(v.Approvals))
	for _, a := range v.Approvals {
		approvals = append(approvals, apigen.Approval{
			PersonId:     a.PersonID,
			CredentialId: a.CredentialID,
			SignedAt:     a.SignedAt.UTC(),
			Seq:          a.Seq,
		})
	}
	slices.SortStableFunc(approvals, func(a, b apigen.Approval) int {
		switch {
		case a.Seq < b.Seq:
			return -1
		case a.Seq > b.Seq:
			return 1
		default:
			return 0
		}
	})
	var rejection *apigen.Approval
	if v.Rejected != nil {
		rejection = &apigen.Approval{
			PersonId:     v.Rejected.Rejected.PersonID,
			CredentialId: v.Rejected.Rejected.Assertion.CredentialID,
			SignedAt:     v.Rejected.At.UTC(),
			Seq:          v.Rejected.Seq,
		}
	}
	return apigen.Proposal{
		ProposalId:     v.Row.ProposalID,
		Action:         action,
		Digest:         v.Digest,
		Display:        proposals.Display(v.Action),
		BasePolicyHash: v.Row.BasePolicyHash,
		AppliesAt:      time.Unix(v.Action.AppliesAt, 0).UTC(),
		ExpiresAt:      time.Unix(v.Action.Expires, 0).UTC(),
		CreatedAt:      v.CreatedAt.UTC(),
		Status:         status,
		Approvals:      approvals,
		Rejection:      rejection,
		Quorum: apigen.QuorumState{
			RequiredPeople: v.QuorumRequired,
			ApprovedPeople: v.ApprovedPeople,
			Satisfied:      v.ApprovedPeople >= v.QuorumRequired,
		},
		ApproveUrl: proposals.ApproveURL(v.Row.ProposalID),
		Effect:     effect,
	}, nil
}

// proposalView adds the policy.change policy_diff to the core response.
func proposalView(v proposals.Verified, now time.Time) (apigen.Proposal, error) {
	view, err := proposalViewCore(v, now)
	if err != nil {
		return apigen.Proposal{}, err
	}
	diff, err := proposalPolicyDiff(v)
	if err != nil {
		return apigen.Proposal{}, err
	}
	view.PolicyDiff = diff
	return view, nil
}

func proposalSummaryFromView(view apigen.Proposal) apigen.ProposalSummary {
	return apigen.ProposalSummary{
		ProposalId:     view.ProposalId,
		Action:         view.Action,
		Digest:         view.Digest,
		Display:        view.Display,
		BasePolicyHash: view.BasePolicyHash,
		AppliesAt:      view.AppliesAt,
		ExpiresAt:      view.ExpiresAt,
		CreatedAt:      view.CreatedAt,
		Status:         apigen.ProposalSummaryStatus(view.Status),
		Rejection:      view.Rejection,
		Quorum:         view.Quorum,
		ApproveUrl:     view.ApproveUrl,
		Effect:         view.Effect,
	}
}

func normalizeProposalInput(in proposals.ActionRequest) (proposals.ActionRequest, error) {
	switch in.Type {
	case "policy.change":
		if in.Policy == nil {
			return proposals.ActionRequest{}, ErrInvalidParameter
		}
		if err := checks.ValidateNewPolicy(*in.Policy); err != nil {
			return proposals.ActionRequest{}, ErrInvalidParameter
		}
		cp := *in.Policy
		in.Policy = &cp
	case "person.add":
		if err := facts.ValidateGitHubLogin(in.GitHubLogin); err != nil {
			return proposals.ActionRequest{}, ErrInvalidParameter
		}
		if len(in.Roles) < 1 {
			return proposals.ActionRequest{}, ErrInvalidParameter
		}
		roles := append([]string(nil), in.Roles...)
		slices.Sort(roles)
		for i, r := range roles {
			if r != facts.RoleAdmin && r != facts.RoleMember {
				return proposals.ActionRequest{}, ErrInvalidParameter
			}
			if i > 0 && roles[i-1] == r {
				return proposals.ActionRequest{}, ErrInvalidParameter
			}
		}
		in.Roles = roles
	case "key.enroll":
		if err := facts.ValidatePersonID(in.PersonID); err != nil {
			return proposals.ActionRequest{}, ErrInvalidParameter
		}
	case "key.revoke":
		if _, err := facts.ValidateCredentialID(in.CredentialID); err != nil {
			return proposals.ActionRequest{}, ErrInvalidParameter
		}
	default:
		return proposals.ActionRequest{}, ErrInvalidParameter
	}
	return in, nil
}

func requestMatchesProposalAction(in proposals.ActionRequest, a engine.ProposalAction) bool {
	if in.Type != a.Action {
		return false
	}
	switch in.Type {
	case "policy.change":
		return in.Policy != nil && engine.HashPolicy(*in.Policy) == a.PolicyHash
	case "person.add":
		return in.GitHubLogin == a.GitHubLogin && slices.Equal(in.Roles, a.Roles)
	case "key.enroll":
		return in.PersonID == a.PersonID
	case "key.revoke":
		return in.CredentialID == a.CredentialID
	default:
		return false
	}
}

// CreateProposal creates a new pending proposal or returns the existing open
// proposal for the same action. It accepts propose bearers and sessions; it
// returns created=true only when a new proposal.created event was appended.
func (s *Service) CreateProposal(ctx context.Context, p Principal, in proposals.ActionRequest, idempotencyKey string) (apigen.Proposal, bool, error) {
	perm := authz.ProposalActionPermission(in.Type)
	if err := authorize(p, perm); err != nil {
		return apigen.Proposal{}, false, err
	}
	return s.createProposal(ctx, p, in, idempotencyKey)
}

// RevokeKey creates a new key.revoke proposal for the credential or returns
// the existing open one. It is session-only and shares the proposal-creation
// core: revocation takes effect only through admin-quorum approval with fresh
// WebAuthn assertions and apply appending credential.revoked.
func (s *Service) RevokeKey(ctx context.Context, p Principal, credentialID, idempotencyKey string) (apigen.Proposal, bool, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.Proposal{}, false, err
	}
	if _, err := facts.ValidateCredentialID(credentialID); err != nil {
		return apigen.Proposal{}, false, ErrInvalidParameter
	}
	return s.createProposal(ctx, p, proposals.ActionRequest{Type: "key.revoke", CredentialID: credentialID}, idempotencyKey)
}

func (s *Service) createProposal(ctx context.Context, p Principal, in proposals.ActionRequest, idempotencyKey string) (apigen.Proposal, bool, error) {
	perm := authz.ProposalActionPermission(in.Type)
	if err := authorize(p, perm); err != nil {
		return apigen.Proposal{}, false, err
	}
	if idempotencyKey != "" {
		if err := facts.ValidateIdempotencyKey(idempotencyKey); err != nil {
			return apigen.Proposal{}, false, ErrInvalidParameter
		}
	}
	in, err := normalizeProposalInput(in)
	if err != nil {
		return apigen.Proposal{}, false, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.Proposal{}, false, fmt.Errorf("api: begin proposal create: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, perm); err != nil {
		return apigen.Proposal{}, false, err
	}
	if err := lockOrgHead(ctx, tx, p.Org); err != nil {
		return apigen.Proposal{}, false, err
	}
	view, created, err := createProposalTx(ctx, tx, p, in, idempotencyKey, s.now().UTC().Truncate(time.Microsecond))
	if err != nil {
		return apigen.Proposal{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.Proposal{}, false, fmt.Errorf("api: commit proposal create: %w", err)
	}
	return view, created, nil
}

// createProposalTx is the creation itself, inside the caller's transaction: it
// returns the open proposal for the same action, or supersedes a stale or
// expired one and appends a new proposal.created. An approved proposal never
// expires: it waits until applies_at, so it is returned as the open one.
//
// The caller must have authorized p, normalized in, taken the org head lock in
// tx and read now after the lock. It commits on success and rolls back on
// error.
func createProposalTx(ctx context.Context, tx pgx.Tx, p Principal, in proposals.ActionRequest, idempotencyKey string, now time.Time) (apigen.Proposal, bool, error) {
	q := queries.New(tx)
	basePolicy, baseHash, err := facts.LatestPolicy(ctx, tx, p.Org)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return apigen.Proposal{}, false, ErrInternal
		case errors.Is(err, facts.ErrInvalid):
			return apigen.Proposal{}, false, ErrChainInvalid
		default:
			return apigen.Proposal{}, false, fmt.Errorf("api: load policy for proposal: %w", err)
		}
	}
	if idempotencyKey != "" {
		row, err := q.GetProposalByIdempotencyKey(ctx, queries.GetProposalByIdempotencyKeyParams{
			OrgID: p.Org, IdempotencyKey: pgtype.Text{String: idempotencyKey, Valid: true},
		})
		switch {
		case err == nil:
			v, lerr := proposals.LoadVerified(ctx, tx, p.Org, row.ProposalID)
			if lerr != nil {
				return apigen.Proposal{}, false, mapProposalLoadError(lerr)
			}
			if !requestMatchesProposalAction(in, v.Action) {
				return apigen.Proposal{}, false, ErrConflict
			}
			view, verr := proposalView(v, now)
			if verr != nil {
				return apigen.Proposal{}, false, verr
			}
			return view, false, nil
		case errors.Is(err, pgx.ErrNoRows):
		default:
			return apigen.Proposal{}, false, fmt.Errorf("api: load proposal by idempotency key: %w", err)
		}
	}
	var newPolicyHash string
	switch in.Type {
	case "policy.change":
		newPolicyHash = engine.HashPolicy(*in.Policy)
		if newPolicyHash == "" {
			return apigen.Proposal{}, false, ErrInvalidParameter
		}
		if newPolicyHash == baseHash {
			return apigen.Proposal{}, false, ErrInvalidState
		}
		// A historical policy hash may be proposed again (operational rollback
		// A -> B -> A): policy.version events are keyed by seq, so reinstalling
		// a previous policy appends a new event with the same hash. Only the
		// current policy hash is refused as a no-op.
		// The new policy's governance admins must resolve to verified admin
		// people now so an approved policy cannot lock out the proposal API.
		if _, _, err := proposals.EffectiveAdmins(ctx, tx, p.Org, *in.Policy, 0); err != nil {
			switch {
			case errors.Is(err, proposals.ErrInvalidAdmins):
				return apigen.Proposal{}, false, ErrInvalidState
			case errors.Is(err, facts.ErrInvalid):
				return apigen.Proposal{}, false, ErrChainInvalid
			default:
				return apigen.Proposal{}, false, fmt.Errorf("api: validate new policy admins: %w", err)
			}
		}
	case "person.add":
		taken, err := proposals.LoginTaken(ctx, tx, p.Org, in.GitHubLogin)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.Proposal{}, false, ErrChainInvalid
			}
			return apigen.Proposal{}, false, fmt.Errorf("api: check person login: %w", err)
		}
		if taken {
			return apigen.Proposal{}, false, ErrConflict
		}
	case "key.enroll":
		if _, err := facts.LatestPersonAdded(ctx, tx, p.Org, in.PersonID); err != nil {
			if errors.Is(err, facts.ErrNotFound) {
				return apigen.Proposal{}, false, ErrNotFound
			}
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.Proposal{}, false, ErrChainInvalid
			}
			return apigen.Proposal{}, false, fmt.Errorf("api: load key.enroll person: %w", err)
		}
	case "key.revoke":
		state, err := facts.LoadCredentialState(ctx, tx, p.Org, in.CredentialID)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) {
				return apigen.Proposal{}, false, ErrNotFound
			}
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.Proposal{}, false, ErrChainInvalid
			}
			return apigen.Proposal{}, false, fmt.Errorf("api: load key.revoke credential: %w", err)
		}
		if state.Revoked {
			return apigen.Proposal{}, false, ErrInvalidState
		}
	}

	openRows, err := q.ListOpenProposalsForOrg(ctx, p.Org)
	if err != nil {
		return apigen.Proposal{}, false, fmt.Errorf("api: list open proposals: %w", err)
	}
	log := proposals.NewFullLog(now)
	writer := proposals.NewWriter(log)
	for _, open := range openRows {
		v, lerr := proposals.LoadVerified(ctx, tx, p.Org, open.ProposalID)
		if lerr != nil {
			return apigen.Proposal{}, false, mapProposalLoadError(lerr)
		}
		if v.Applied != nil || v.Superseded != nil || v.Rejected != nil {
			continue
		}
		if !requestMatchesProposalAction(in, v.Action) {
			continue
		}
		if v.Action.BasePolicyHash != baseHash {
			if _, err := writer.AppendProposalSuperseded(ctx, tx, p.Org, actorApp, facts.ProposalSuperseded{
				ProposalID: v.Row.ProposalID,
				Reason:     facts.SupersededStaleBase,
			}, now); err != nil {
				return apigen.Proposal{}, false, fmt.Errorf("api: supersede stale proposal: %w", err)
			}
			continue
		}
		// Only a proposal without its approvals expires. If suggesting the same
		// change again could replace an approved one, a stolen key could keep
		// cancelling its own waiting revocation.
		if v.ApprovedPeople < v.QuorumRequired && now.Unix() > v.Action.Expires {
			if _, err := writer.AppendProposalSuperseded(ctx, tx, p.Org, actorApp, facts.ProposalSuperseded{
				ProposalID: v.Row.ProposalID,
				Reason:     facts.SupersededPrecondition,
			}, now); err != nil {
				return apigen.Proposal{}, false, fmt.Errorf("api: supersede expired proposal: %w", err)
			}
			continue
		}
		view, verr := proposalView(v, now)
		if verr != nil {
			return apigen.Proposal{}, false, verr
		}
		return view, false, nil
	}

	proposalID, err := proposals.NewProposalID()
	if err != nil {
		return apigen.Proposal{}, false, err
	}
	nonce, err := proposals.NewNonce()
	if err != nil {
		return apigen.Proposal{}, false, err
	}
	appliesAt := proposals.AppliesAt(basePolicy, now)
	expires := proposals.ExpiresAt(now)
	if appliesAt < 1 || expires < 1 {
		return apigen.Proposal{}, false, ErrInternal
	}
	action := engine.ProposalAction{
		Action:         in.Type,
		Org:            p.Org,
		BasePolicyHash: baseHash,
		AppliesAt:      appliesAt,
		Nonce:          nonce,
		Expires:        expires,
	}
	switch in.Type {
	case "policy.change":
		action.PolicyHash = newPolicyHash
	case "person.add":
		action.GitHubLogin = in.GitHubLogin
		action.Roles = append([]string(nil), in.Roles...)
		if basePolicy.AddRounds() == 1 {
			action.FirstKey = true
		}
	case "key.enroll":
		action.PersonID = in.PersonID
	case "key.revoke":
		action.CredentialID = in.CredentialID
	}
	proposer := ""
	if p.Kind == KindSession {
		proposer = p.PersonID
	}
	payload := facts.ProposalCreated{
		ProposalID:       proposalID,
		Action:           action,
		ProposerPersonID: proposer,
		IdempotencyKey:   idempotencyKey,
	}
	if in.Type == "policy.change" {
		policy := *in.Policy
		payload.Policy = &policy
	}
	if _, err := writer.AppendProposalCreated(ctx, tx, p.Org, actorApp, payload, now); err != nil {
		return apigen.Proposal{}, false, fmt.Errorf("api: append proposal.created: %w", err)
	}
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.Proposal{}, false, mapProposalLoadError(err)
	}
	view, err := proposalView(v, now)
	if err != nil {
		return apigen.Proposal{}, false, err
	}
	return view, true, nil
}

// GetProposal returns a proposal with its verified approvals and quorum state.
func (s *Service) GetProposal(ctx context.Context, p Principal, proposalID string) (apigen.Proposal, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.Proposal{}, err
	}
	if err := facts.ValidateProposalID(proposalID); err != nil {
		return apigen.Proposal{}, ErrInvalidParameter
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: begin proposal read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.Proposal{}, err
	}
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.Proposal{}, mapProposalLoadError(err)
	}
	return proposalView(v, s.now().UTC())
}

// ListProposals lists proposals newest first with keyset cursor paging.
func (s *Service) ListProposals(ctx context.Context, p Principal, params ListProposalsParams) (apigen.ProposalList, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.ProposalList{}, err
	}
	if params.Limit < 1 || params.Limit > maxProposalLimit {
		return apigen.ProposalList{}, ErrInvalidParameter
	}
	switch params.Status {
	case "", "pending", "approved", "applied", "expired", "superseded", "rejected":
	default:
		return apigen.ProposalList{}, ErrInvalidParameter
	}
	var beforeSeq int64
	if params.Cursor != "" {
		seq, err := decodeProposalCursor(params.Cursor)
		if err != nil {
			return apigen.ProposalList{}, ErrInvalidCursor
		}
		beforeSeq = seq
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.ProposalList{}, fmt.Errorf("api: begin proposal list: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.ProposalList{}, err
	}
	rows, err := queries.New(tx).ListProposalsForOrg(ctx, p.Org)
	if err != nil {
		return apigen.ProposalList{}, fmt.Errorf("api: list proposals: %w", err)
	}
	now := s.now().UTC()
	items := make([]apigen.ProposalSummary, 0, params.Limit)
	var lastSeq int64
	hasMore := false
	for _, row := range rows {
		if beforeSeq != 0 && row.CreatedSeq >= beforeSeq {
			continue
		}
		v, lerr := proposals.LoadVerified(ctx, tx, p.Org, row.ProposalID)
		if lerr != nil {
			return apigen.ProposalList{}, mapProposalLoadError(lerr)
		}
		view, verr := proposalViewCore(v, now)
		if verr != nil {
			return apigen.ProposalList{}, verr
		}
		if params.Status != "" && string(view.Status) != params.Status {
			continue
		}
		if len(items) == params.Limit {
			hasMore = true
			break
		}
		items = append(items, proposalSummaryFromView(view))
		lastSeq = v.Row.CreatedSeq
	}
	var next *string
	if hasMore {
		cursor := encodeProposalCursor(lastSeq)
		next = &cursor
	}
	return apigen.ProposalList{Items: items, NextCursor: next}, nil
}

// ApproveProposal verifies a fresh WebAuthn assertion from the session's
// credential over the server-computed proposal digest, records
// credential.asserted and proposal.approved atomically and applies the
// proposal when quorum is met and applies_at has passed. A stale base policy
// is refused with ErrInvalidState before recording anything.
func (s *Service) ApproveProposal(ctx context.Context, p Principal, proposalID string, assertion facts.ReleaseAssertion, idempotencyKey string) (apigen.Proposal, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.Proposal{}, err
	}
	if err := facts.ValidateProposalID(proposalID); err != nil {
		return apigen.Proposal{}, ErrInvalidParameter
	}
	if idempotencyKey != "" {
		if err := facts.ValidateIdempotencyKey(idempotencyKey); err != nil {
			return apigen.Proposal{}, ErrInvalidParameter
		}
	}
	decoded, err := decodeAssertionInput(assertion)
	if err != nil {
		return apigen.Proposal{}, ErrInvalidParameter
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: begin proposal approval: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionNone); err != nil {
		return apigen.Proposal{}, err
	}
	if err := lockOrgHead(ctx, tx, p.Org); err != nil {
		return apigen.Proposal{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	view, err := approveProposalTx(ctx, tx, p, proposalID, assertion, decoded, now)
	if err != nil {
		if errors.Is(err, keys.ErrCounterRegression) {
			if err := tx.Commit(ctx); err != nil {
				return apigen.Proposal{}, fmt.Errorf("api: commit proposal credential.counter_regression: %w", err)
			}
			return apigen.Proposal{}, ErrForbidden
		}
		return apigen.Proposal{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: commit proposal approval: %w", err)
	}
	return view, nil
}

// approveProposalTx is the approval itself, inside the caller's transaction:
// it checks the assertion from the session's credential over the proposal
// digest, records credential.asserted and proposal.approved, and applies the
// proposal when this approval meets the quorum and applies_at has passed. The
// returned proposal shows whether it applied.
//
// The caller must have taken the org head lock in tx, then checked the session
// (a check from before the lock misses a revoke that committed while waiting),
// decoded decoded from this same assertion and read now after the lock. A nil
// error means the approval was recorded, not that the proposal applied: a
// caller that needs that checks the returned status, and one that acts on the
// proposal checks its action and person. The caller commits on success and
// rolls back on error, with one exception: an error matching
// keys.ErrCounterRegression (also ErrForbidden) means
// credential.counter_regression is the only thing written in this function,
// and the caller must commit so that it stays on record.
func approveProposalTx(ctx context.Context, tx pgx.Tx, p Principal, proposalID string, assertion facts.ReleaseAssertion, decoded decodedReleaseAssertion, now time.Time) (apigen.Proposal, error) {
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.Proposal{}, mapProposalLoadError(err)
	}
	q := queries.New(tx)
	// Replay of an already accepted approval is a conflict before any state
	// or verification steps so it never records a counter regression.
	used, err := q.NonceUseExists(ctx, queries.NonceUseExistsParams{
		OrgID: p.Org, CredentialID: decoded.CredentialID, Nonce: v.Action.Nonce,
	})
	if err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: check proposal nonce use: %w", err)
	}
	if used {
		return apigen.Proposal{}, ErrConflict
	}
	if v.BaseStale {
		return apigen.Proposal{}, ErrInvalidState
	}
	if v.Applied != nil || v.Superseded != nil || v.Rejected != nil || v.Row.Status != "pending" ||
		now.Unix() > v.Action.Expires || v.ApprovedPeople >= v.QuorumRequired {
		return apigen.Proposal{}, ErrInvalidState
	}
	if decoded.CredentialID != p.CredentialID {
		return apigen.Proposal{}, ErrForbidden
	}
	state, err := facts.LoadCredentialState(ctx, tx, p.Org, decoded.CredentialID)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return apigen.Proposal{}, ErrForbidden
		case errors.Is(err, facts.ErrInvalid):
			return apigen.Proposal{}, ErrChainInvalid
		default:
			return apigen.Proposal{}, fmt.Errorf("api: load proposal credential state: %w", err)
		}
	}
	if state.Revoked || state.Enrolled.PersonID != p.PersonID {
		return apigen.Proposal{}, ErrForbidden
	}
	if err := proposals.CheckApprover(v, state.Enrolled, now); err != nil {
		return apigen.Proposal{}, ErrForbidden
	}
	rp, err := facts.LatestRP(ctx, tx, p.Org)
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrNotFound):
			return apigen.Proposal{}, ErrInternal
		case errors.Is(err, facts.ErrInvalid):
			return apigen.Proposal{}, ErrChainInvalid
		default:
			return apigen.Proposal{}, fmt.Errorf("api: load gate.rp_configured: %w", err)
		}
	}
	recAssert, verifyErr := keys.VerifyAndRecordAssertion(ctx, tx, keyWriterAt(now), keys.AssertionRequest{
		Org:          p.Org,
		Actor:        actorApp,
		CredentialID: decoded.CredentialID,
		Nonce:        v.Action.Nonce,
		Purpose:      facts.PurposeProposal,
		Action:       proposalID,
		Expect: webauthn.Expect{
			RPID:      rp.RPID,
			Origin:    rp.Origin,
			Challenge: v.DigestBytes,
		},
		Assertion: webauthn.Assertion{
			CredentialID:      decoded.CredentialIDBytes,
			AuthenticatorData: decoded.AuthenticatorData,
			ClientDataJSON:    decoded.ClientDataJSON,
			Signature:         decoded.Signature,
			UserHandle:        decoded.UserHandle,
		},
		RequireUsable: true,
		SignedAt:      now.Unix(),
	})
	if verifyErr != nil {
		if errors.Is(verifyErr, keys.ErrCounterRegression) {
			return apigen.Proposal{}, fmt.Errorf("%w: %w", ErrForbidden, verifyErr)
		}
		switch {
		case errors.Is(verifyErr, keys.ErrCredentialNotFound),
			errors.Is(verifyErr, keys.ErrCredentialRevoked),
			errors.Is(verifyErr, keys.ErrCredentialNotReady),
			errors.Is(verifyErr, keys.ErrAssertionRejected):
			return apigen.Proposal{}, ErrForbidden
		case errors.Is(verifyErr, facts.ErrInvalid):
			return apigen.Proposal{}, ErrChainInvalid
		case errors.Is(verifyErr, facts.ErrNotFound):
			return apigen.Proposal{}, ErrForbidden
		default:
			return apigen.Proposal{}, fmt.Errorf("api: verify proposal assertion: %w", verifyErr)
		}
	}
	if !recAssert.Result.UserVerified {
		return apigen.Proposal{}, ErrForbidden
	}
	log := proposals.NewFullLog(now)
	writer := proposals.NewWriter(log)
	if _, err := writer.AppendProposalApproved(ctx, tx, p.Org, actorApp, facts.ProposalApproved{
		ProposalID:   proposalID,
		PersonID:     p.PersonID,
		CredentialID: decoded.CredentialID,
		Digest:       v.Digest,
		Assertion:    assertion,
	}, now); err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: append proposal.approved: %w", err)
	}
	approvedSet := make(map[string]bool, len(v.ApprovedSet)+1)
	for id := range v.ApprovedSet {
		approvedSet[id] = true
	}
	approvedSet[p.PersonID] = true
	if len(approvedSet) >= v.QuorumRequired && now.Unix() >= v.Action.AppliesAt {
		v2, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
		if err != nil {
			return apigen.Proposal{}, mapProposalLoadError(err)
		}
		_, applyErr := proposals.Apply(ctx, tx, log, p.Org, actorApp, now, v2)
		switch {
		case applyErr == nil:
		case errors.Is(applyErr, proposals.ErrStaleBase):
			if _, err := writer.AppendProposalSuperseded(ctx, tx, p.Org, actorApp, facts.ProposalSuperseded{
				ProposalID: proposalID, Reason: facts.SupersededStaleBase,
			}, now); err != nil {
				return apigen.Proposal{}, fmt.Errorf("api: supersede stale proposal: %w", err)
			}
		case errors.Is(applyErr, proposals.ErrPrecondition):
			if _, err := writer.AppendProposalSuperseded(ctx, tx, p.Org, actorApp, facts.ProposalSuperseded{
				ProposalID: proposalID, Reason: facts.SupersededPrecondition,
			}, now); err != nil {
				return apigen.Proposal{}, fmt.Errorf("api: supersede precondition proposal: %w", err)
			}
		case errors.Is(applyErr, facts.ErrInvalid):
			return apigen.Proposal{}, ErrChainInvalid
		default:
			return apigen.Proposal{}, fmt.Errorf("api: apply proposal: %w", applyErr)
		}
	}
	final, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.Proposal{}, mapProposalLoadError(err)
	}
	view, err := proposalView(final, now)
	if err != nil {
		return apigen.Proposal{}, err
	}
	return view, nil
}
