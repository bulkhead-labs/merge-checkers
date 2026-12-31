package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

// BeginRejectProposal starts rejecting a suggested change: it builds the action
// and returns what the person's key must sign. It writes nothing. It replaces a
// reject this session began earlier.
func (s *Service) BeginRejectProposal(ctx context.Context, p Principal, proposalID string) (apigen.RejectBeginResponse, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.RejectBeginResponse{}, err
	}
	if facts.ValidateProposalID(proposalID) != nil {
		return apigen.RejectBeginResponse{}, ErrInvalidParameter
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.RejectBeginResponse{}, fmt.Errorf("api: begin reject: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.RejectBeginResponse{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	v, err := loadRejectable(ctx, tx, p, proposalID, now)
	if err != nil {
		return apigen.RejectBeginResponse{}, err
	}
	credentialIDs, err := rejectKeys(ctx, tx, p, v, now)
	if err != nil {
		return apigen.RejectBeginResponse{}, err
	}
	nonce, err := proposals.NewNonce()
	if err != nil {
		return apigen.RejectBeginResponse{}, err
	}
	action := engine.RejectAction{
		Action: engine.ActionProposalReject, Org: p.Org, ProposalID: proposalID, ProposalDigest: v.Digest,
		Nonce: nonce, Expires: now.Unix() + facts.RejectTTLSeconds,
	}
	digest, err := action.Digest()
	if err != nil {
		return apigen.RejectBeginResponse{}, fmt.Errorf("api: reject digest: %w", err)
	}
	rp, err := facts.LatestRP(ctx, tx, p.Org)
	if err != nil {
		return apigen.RejectBeginResponse{}, mapRPError(err)
	}
	entry := pendingEntry[engine.RejectAction]{personID: p.PersonID, action: action, expiresAt: time.Unix(action.Expires, 0).UTC()}
	s.rejects.put(p.SessionID, entry, now)
	return apigen.RejectBeginResponse{
		Action: apigen.RejectAction{
			Action: apigen.RejectActionAction(action.Action), Org: action.Org, ProposalId: action.ProposalID,
			ProposalDigest: action.ProposalDigest, Nonce: action.Nonce, Expires: action.Expires,
		},
		Display:   proposals.DisplayReject(action, v.Action),
		ExpiresAt: entry.expiresAt,
		Options: apigen.WebAuthnRequestOptions{
			Challenge:          base64.RawURLEncoding.EncodeToString(digest[:]),
			RpId:               rp.RPID,
			TimeoutMs:          60000,
			UserVerification:   apigen.WebAuthnRequestOptionsUserVerificationRequired,
			AllowCredentialIds: &credentialIDs,
		},
	}, nil
}

// FinishRejectProposal verifies the signature over the reject this session began
// and records it: one credential.asserted and one proposal.rejected in one
// transaction, or nothing. The caller sends only the assertion; what it signs is
// the stored action. The first attempt uses the begun reject up, right or wrong.
// Everything begin checked is checked again under the org head lock, which every
// approval and the sweep also take, so whichever comes first wins.
func (s *Service) FinishRejectProposal(ctx context.Context, p Principal, proposalID string, assertion facts.ReleaseAssertion) (apigen.Proposal, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.Proposal{}, err
	}
	if facts.ValidateProposalID(proposalID) != nil {
		return apigen.Proposal{}, ErrInvalidParameter
	}
	decoded, err := decodeAssertionInput(assertion)
	if err != nil {
		return apigen.Proposal{}, ErrInvalidParameter
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: begin reject finish: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := s.lockOrgForSession(ctx, tx, p, authz.PermissionNone)
	if err != nil {
		return apigen.Proposal{}, err
	}
	entry, ok := s.rejects.take(p.SessionID)
	action := entry.action
	// Before asking for a new begin: starting again is no help when the change
	// has closed.
	v, err := loadRejectable(ctx, tx, p, proposalID, now)
	if err != nil {
		return apigen.Proposal{}, err
	}
	if !ok || !entry.expiresAt.After(now) || action.ProposalID != proposalID || action.ProposalDigest != v.Digest {
		return apigen.Proposal{}, ErrRejectRestart
	}
	if err := recordRejectAssertion(ctx, tx, p, v, action, decoded, now); err != nil {
		// A counter regression also matches ErrForbidden. It is the one refusal
		// that must be committed, or its record is lost.
		if errors.Is(err, keys.ErrCounterRegression) {
			if err := tx.Commit(ctx); err != nil {
				return apigen.Proposal{}, fmt.Errorf("api: commit reject credential.counter_regression: %w", err)
			}
			return apigen.Proposal{}, ErrForbidden
		}
		return apigen.Proposal{}, err
	}
	if _, err := proposals.NewWriter(proposals.NewFullLog(now)).AppendProposalRejected(ctx, tx, p.Org, actorApp, facts.ProposalRejected{
		Action: action, PersonID: p.PersonID, Assertion: assertion,
	}, now); err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.Proposal{}, ErrChainInvalid
		}
		return apigen.Proposal{}, fmt.Errorf("api: append proposal.rejected: %w", err)
	}
	final, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.Proposal{}, mapProposalLoadError(err)
	}
	view, err := proposalView(final, now)
	if err != nil {
		return apigen.Proposal{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.Proposal{}, fmt.Errorf("api: commit reject: %w", err)
	}
	return view, nil
}

// loadRejectable loads a proposal that can still be rejected and that the caller
// may reject, whichever of their keys they use. An approved one never expires: it
// can be rejected until it applies.
func loadRejectable(ctx context.Context, tx pgx.Tx, p Principal, proposalID string, now time.Time) (proposals.Verified, error) {
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return proposals.Verified{}, mapProposalLoadError(err)
	}
	if v.Applied != nil || v.Superseded != nil || v.Rejected != nil || v.BaseStale ||
		(v.ApprovedPeople < v.QuorumRequired && now.Unix() > v.Action.Expires) {
		return proposals.Verified{}, ErrInvalidState
	}
	if !slices.Contains(v.Admins, p.PersonID) {
		return proposals.Verified{}, ErrForbidden
	}
	switch err := proposals.CheckRejecter(v, p.PersonID); {
	case errors.Is(err, proposals.ErrOwnRemoval):
		return proposals.Verified{}, ErrRejectOwnRemoval
	case err != nil:
		return proposals.Verified{}, ErrForbidden
	}
	return v, nil
}

// rejectKeys returns the credential ids of the caller's own keys that could
// approve v now. It is ErrRejectKeyWaiting when a key only has to wait, and
// ErrForbidden when none will do.
func rejectKeys(ctx context.Context, tx pgx.Tx, p Principal, v proposals.Verified, now time.Time) ([]string, error) {
	own, err := ownKeys(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	var ids []string
	waiting := false
	for _, state := range own {
		usable := time.Unix(state.Enrolled.UsableAfter, 0)
		switch {
		case proposals.CheckApprover(v, state.Enrolled, now) == nil:
			ids = append(ids, state.Enrolled.CredentialID)
		case usable.After(now) && proposals.CheckApprover(v, state.Enrolled, usable) == nil:
			waiting = true
		}
	}
	switch {
	case len(ids) > 0:
		return ids, nil
	case waiting:
		return nil, ErrRejectKeyWaiting
	default:
		return nil, ErrForbidden
	}
}

// recordRejectAssertion verifies the signature over action with one of the
// caller's own keys that could approve v, and records it as credential.asserted
// with purpose reject. An error matching keys.ErrCounterRegression must be
// committed by the caller.
func recordRejectAssertion(ctx context.Context, tx pgx.Tx, p Principal, v proposals.Verified, action engine.RejectAction, decoded decodedReleaseAssertion, now time.Time) error {
	own, err := ownKeys(ctx, tx, p)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(own, func(state facts.CredentialState) bool {
		return state.Enrolled.CredentialID == decoded.CredentialID && proposals.CheckApprover(v, state.Enrolled, now) == nil
	}) {
		return ErrForbidden
	}
	digest, err := action.Digest()
	if err != nil {
		return fmt.Errorf("api: reject digest: %w", err)
	}
	return recordOwnAssertion(ctx, tx, p, facts.PurposeReject, action.ProposalID, action.Nonce, digest, decoded, now)
}
