package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

// lockOrgForSession takes the org head lock for a session write and returns
// the time to use for it. The session is checked before the lock, so that a
// dead one never waits, and again after it: a sign-out or revoke may have
// committed while this call waited.
func (s *Service) lockOrgForSession(ctx context.Context, tx pgx.Tx, p Principal, perm authz.Permission) (time.Time, error) {
	if err := s.requirePermission(ctx, tx, p, perm); err != nil {
		return time.Time{}, err
	}
	if err := lockOrgHead(ctx, tx, p.Org); err != nil {
		return time.Time{}, err
	}
	if err := s.requirePermission(ctx, tx, p, perm); err != nil {
		return time.Time{}, err
	}
	return s.now().UTC().Truncate(time.Microsecond), nil
}

func (s *Service) checkAddKeyCall(p Principal, idempotencyKey string) error {
	if err := authorizeSession(p); err != nil {
		return err
	}
	if idempotencyKey != "" {
		if err := facts.ValidateIdempotencyKey(idempotencyKey); err != nil {
			return ErrInvalidParameter
		}
	}
	if s.enroll == nil {
		return fmt.Errorf("api: enrollment is not configured: %w", ErrInternal)
	}
	return nil
}

// BeginAddKey starts adding another key to the caller's own account. It finds
// the caller's unused key.enroll approval, or opens the request for one, and
// returns a confirmation to sign when the caller's own key is all that is
// still needed. Otherwise it returns only the request, which someone else must
// approve or whose waiting time must pass. It replaces any earlier step open in
// this session.
func (s *Service) BeginAddKey(ctx context.Context, p Principal, idempotencyKey string) (apigen.AddKeyBeginResponse, error) {
	if err := s.checkAddKeyCall(p, idempotencyKey); err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, fmt.Errorf("api: begin add key: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := s.lockOrgForSession(ctx, tx, p, authz.PermissionPeoplePropose)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	state, err := facts.LoadCredentialState(ctx, tx, p.Org, p.CredentialID)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, mapProposalLoadError(err)
	}
	if state.Enrolled.UsableAfter > now.Unix() {
		return apigen.AddKeyBeginResponse{}, ErrKeyWaiting
	}
	_, link, err := loadPersonView(ctx, tx, p.Org, p.PersonID)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	if link == nil {
		return apigen.AddKeyBeginResponse{}, ErrForbidden
	}
	v, err := ownKeyEnroll(ctx, tx, p, now)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	view, err := proposalViewCore(v, now)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	resp := apigen.AddKeyBeginResponse{Proposal: proposalSummaryFromView(view)}
	entry, display, digest, err := addKeyConfirmation(p, v, state.Enrolled, now)
	if err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	if entry != nil {
		rp, err := facts.LatestRP(ctx, tx, p.Org)
		if err != nil {
			return apigen.AddKeyBeginResponse{}, mapRPError(err)
		}
		resp.Confirm = &apigen.AddKeyConfirmation{
			Display:   display,
			ExpiresAt: entry.expiresAt,
			Options: apigen.WebAuthnRequestOptions{
				Challenge:          base64.RawURLEncoding.EncodeToString(digest[:]),
				RpId:               rp.RPID,
				TimeoutMs:          60000,
				UserVerification:   apigen.WebAuthnRequestOptionsUserVerificationRequired,
				AllowCredentialIds: &[]string{p.CredentialID},
			},
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.AddKeyBeginResponse{}, fmt.Errorf("api: commit add key begin: %w", err)
	}
	if entry == nil {
		s.addKeys.drop(p.SessionID)
		return resp, nil
	}
	if err := s.addKeys.put(p.SessionID, entry, now); err != nil {
		return apigen.AddKeyBeginResponse{}, err
	}
	return resp, nil
}

// ownKeyEnroll returns the caller's own key.enroll proposal to continue with:
// an applied one that has not been used, else an approved one still waiting to
// apply, else the open or newly created request. The approved one is looked for
// first because createProposalTx cancels it once it is past its expiry, which
// is shorter than the longest waiting time the rules allow.
func ownKeyEnroll(ctx context.Context, tx pgx.Tx, p Principal, now time.Time) (proposals.Verified, error) {
	q := queries.New(tx)
	unused, err := q.ListUnusedKeyEnrollApprovals(ctx, queries.ListUnusedKeyEnrollApprovalsParams{OrgID: p.Org, PersonID: p.PersonID})
	if err != nil {
		return proposals.Verified{}, fmt.Errorf("api: list unused key approvals: %w", err)
	}
	for _, proposalID := range unused {
		v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
		if err != nil {
			return proposals.Verified{}, mapProposalLoadError(err)
		}
		if isOwnKeyEnroll(p, v) && v.Applied != nil {
			return v, nil
		}
	}
	open, err := q.ListOpenProposalsForOrg(ctx, p.Org)
	if err != nil {
		return proposals.Verified{}, fmt.Errorf("api: list open proposals: %w", err)
	}
	for _, row := range open {
		if row.ActionType != "key.enroll" || row.Status != "approved" {
			continue
		}
		v, err := proposals.LoadVerified(ctx, tx, p.Org, row.ProposalID)
		if err != nil {
			return proposals.Verified{}, mapProposalLoadError(err)
		}
		if isOwnKeyEnroll(p, v) && !v.BaseStale {
			return v, nil
		}
	}
	view, _, err := createProposalTx(ctx, tx, p, proposals.ActionRequest{Type: "key.enroll", PersonID: p.PersonID}, "", now)
	if err != nil {
		return proposals.Verified{}, err
	}
	v, err := proposals.LoadVerified(ctx, tx, p.Org, view.ProposalId)
	if err != nil {
		return proposals.Verified{}, mapProposalLoadError(err)
	}
	return v, nil
}

func isOwnKeyEnroll(p Principal, v proposals.Verified) bool {
	return v.Action.Action == "key.enroll" && v.Action.Org == p.Org && v.Action.PersonID == p.PersonID
}

// addKeyConfirmation returns the confirmation the session's key can sign now
// for v, or a nil entry when v still needs someone else or time. For an applied
// approval it is a new key.add action. For a pending one whose last missing
// approval is this person's, it is the proposal itself, so the only admin signs
// once.
func addKeyConfirmation(p Principal, v proposals.Verified, enrolled facts.CredentialEnrolled, now time.Time) (*addKeyEntry, string, [32]byte, error) {
	expires := now.Unix() + int64(addKeyTTL/time.Second)
	if v.Applied != nil {
		nonce, err := proposals.NewNonce()
		if err != nil {
			return nil, "", [32]byte{}, err
		}
		action := enroll.KeyAddAction{
			Action: "key.add", Org: p.Org, PersonID: p.PersonID, ProposalID: v.Row.ProposalID,
			SessionID: p.SessionID, Nonce: nonce, Expires: expires,
		}
		digest, err := action.Digest()
		if err != nil {
			return nil, "", [32]byte{}, fmt.Errorf("api: key.add digest: %w", err)
		}
		return &addKeyEntry{proposalID: v.Row.ProposalID, expiresAt: time.Unix(expires, 0).UTC(), action: &action}, action.Display(), digest, nil
	}
	if v.Superseded != nil || v.BaseStale || v.Row.Status != "pending" ||
		now.Unix() > v.Action.Expires || now.Unix() < v.Action.AppliesAt ||
		v.ApprovedSet[p.PersonID] || v.ApprovedPeople+1 < v.QuorumRequired ||
		proposals.CheckApprover(v, enrolled, now) != nil {
		return nil, "", [32]byte{}, nil
	}
	expires = min(expires, v.Action.Expires)
	return &addKeyEntry{proposalID: v.Row.ProposalID, expiresAt: time.Unix(expires, 0).UTC()}, proposals.Display(v.Action), v.DigestBytes, nil
}

// ConfirmAddKey checks the signature BeginAddKey asked for and opens a window
// of a few minutes in which this session may add one key. The waiting
// confirmation is used up by the first attempt, right or wrong. When the
// signature is also the last approval, the approval is recorded and applied in
// the same transaction, and nothing remains if it does not apply.
func (s *Service) ConfirmAddKey(ctx context.Context, p Principal, assertion facts.ReleaseAssertion, idempotencyKey string) (apigen.AddKeyConfirmResponse, error) {
	if err := s.checkAddKeyCall(p, idempotencyKey); err != nil {
		return apigen.AddKeyConfirmResponse{}, err
	}
	decoded, err := decodeAssertionInput(assertion)
	if err != nil {
		return apigen.AddKeyConfirmResponse{}, ErrInvalidParameter
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.AddKeyConfirmResponse{}, fmt.Errorf("api: begin add key confirm: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := s.lockOrgForSession(ctx, tx, p, authz.PermissionNone)
	if err != nil {
		return apigen.AddKeyConfirmResponse{}, err
	}
	entry, ok := s.addKeys.takeConfirmation(p.SessionID)
	if !ok || !entry.expiresAt.After(now) {
		return apigen.AddKeyConfirmResponse{}, ErrAddKeyRestart
	}
	if decoded.CredentialID != p.CredentialID {
		return apigen.AddKeyConfirmResponse{}, ErrForbidden
	}
	v, err := loadOwnUnusedKeyEnroll(ctx, tx, p, entry.proposalID)
	if err != nil {
		return apigen.AddKeyConfirmResponse{}, err
	}
	if entry.action == nil {
		err = approveOwnKeyTx(ctx, tx, p, entry.proposalID, assertion, decoded, now)
	} else if v.Applied == nil {
		err = ErrAddKeyRestart
	} else {
		err = recordKeyAddTx(ctx, tx, p, *entry.action, decoded, now)
	}
	if err != nil {
		// A counter regression also matches ErrForbidden. It is the one refusal
		// that must be committed, or its record is lost.
		if errors.Is(err, keys.ErrCounterRegression) {
			if err := tx.Commit(ctx); err != nil {
				return apigen.AddKeyConfirmResponse{}, fmt.Errorf("api: commit add key credential.counter_regression: %w", err)
			}
			return apigen.AddKeyConfirmResponse{}, ErrForbidden
		}
		return apigen.AddKeyConfirmResponse{}, err
	}
	options, challenge, err := enroll.OwnKeyOptions(ctx, tx, p.Org, p.PersonID)
	if err != nil {
		return apigen.AddKeyConfirmResponse{}, mapEnrollError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.AddKeyConfirmResponse{}, fmt.Errorf("api: commit add key confirm: %w", err)
	}
	// Only a committed confirmation opens the window.
	window := &addKeyEntry{proposalID: entry.proposalID, expiresAt: now.Add(addKeyTTL), challenge: challenge}
	if err := s.addKeys.put(p.SessionID, window, now); err != nil {
		return apigen.AddKeyConfirmResponse{}, err
	}
	return apigen.AddKeyConfirmResponse{ProposalId: window.proposalID, ExpiresAt: window.expiresAt, Options: options}, nil
}

// loadOwnUnusedKeyEnroll loads the caller's own key.enroll proposal and refuses
// one that already gave a key or a link. The caller holds the org head lock.
func loadOwnUnusedKeyEnroll(ctx context.Context, tx pgx.Tx, p Principal, proposalID string) (proposals.Verified, error) {
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return proposals.Verified{}, ErrChainInvalid
		}
		return proposals.Verified{}, mapProposalLoadError(err)
	}
	if !isOwnKeyEnroll(p, v) {
		return proposals.Verified{}, ErrChainInvalid
	}
	used, err := queries.New(tx).CountEnrollInvitesForProposal(ctx, queries.CountEnrollInvitesForProposalParams{
		OrgID: p.Org, ProposalID: pgtype.Text{String: proposalID, Valid: true},
	})
	if err != nil {
		return proposals.Verified{}, fmt.Errorf("api: check approval use: %w", err)
	}
	if used > 0 {
		return proposals.Verified{}, ErrAddKeyRestart
	}
	return v, nil
}

// approveOwnKeyTx records the signature as the proposal's normal approval and
// requires that it applied the proposal. Any other outcome is an error, so the
// caller rolls the approval back.
func approveOwnKeyTx(ctx context.Context, tx pgx.Tx, p Principal, proposalID string, assertion facts.ReleaseAssertion, decoded decodedReleaseAssertion, now time.Time) error {
	view, err := approveProposalTx(ctx, tx, p, proposalID, assertion, decoded, now)
	switch {
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrConflict):
		// Someone else finished the approval, or the rules changed.
		return ErrAddKeyRestart
	case err != nil:
		return err
	case view.Status != apigen.ProposalStatusApplied:
		return ErrAddKeyRestart
	}
	return nil
}

// recordKeyAddTx verifies the signature over a key.add action and records it as
// credential.asserted with purpose enroll and the proposal id as its action.
// An error matching keys.ErrCounterRegression must be committed by the caller.
func recordKeyAddTx(ctx context.Context, tx pgx.Tx, p Principal, action enroll.KeyAddAction, decoded decodedReleaseAssertion, now time.Time) error {
	digest, err := action.Digest()
	if err != nil {
		return fmt.Errorf("api: key.add digest: %w", err)
	}
	return recordOwnAssertion(ctx, tx, p, facts.PurposeEnroll, action.ProposalID, action.Nonce, digest, decoded, now)
}

// recordOwnAssertion verifies a signature over digest and records it as
// credential.asserted for purpose and action. The key must be one of the caller's
// own, past its waiting time, and must have verified the user. An error matching
// keys.ErrCounterRegression must be committed by the caller; after any other the
// caller must roll back.
func recordOwnAssertion(ctx context.Context, tx pgx.Tx, p Principal, purpose, action, nonce string, digest [32]byte, decoded decodedReleaseAssertion, now time.Time) error {
	rp, err := facts.LatestRP(ctx, tx, p.Org)
	if err != nil {
		return mapRPError(err)
	}
	rec, err := keys.VerifyAndRecordAssertion(ctx, tx, keyWriterAt(now), keys.AssertionRequest{
		Org:          p.Org,
		Actor:        actorApp,
		CredentialID: decoded.CredentialID,
		Nonce:        nonce,
		Purpose:      purpose,
		Action:       action,
		Expect:       webauthn.Expect{RPID: rp.RPID, Origin: rp.Origin, Challenge: digest},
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
	switch {
	case errors.Is(err, keys.ErrCounterRegression):
		return err
	case errors.Is(err, keys.ErrCredentialNotFound), errors.Is(err, keys.ErrCredentialRevoked),
		errors.Is(err, keys.ErrCredentialNotReady), errors.Is(err, keys.ErrAssertionRejected):
		return ErrForbidden
	case errors.Is(err, facts.ErrInvalid):
		return ErrChainInvalid
	case err != nil:
		return fmt.Errorf("api: verify %s assertion: %w", purpose, err)
	}
	if !rec.Result.UserVerified || rec.State.Enrolled.PersonID != p.PersonID {
		return ErrForbidden
	}
	return nil
}

func mapRPError(err error) error {
	switch {
	case errors.Is(err, facts.ErrNotFound):
		return ErrInternal
	case errors.Is(err, facts.ErrInvalid):
		return ErrChainInvalid
	default:
		return fmt.Errorf("api: load gate.rp_configured: %w", err)
	}
}

// FinishAddKey adds the new key in the window ConfirmAddKey opened and uses up
// the approval in the same transaction. The current rules decide whether the
// key is accepted and when it becomes usable. A refused key leaves the window
// open for another one until it runs out.
func (s *Service) FinishAddKey(ctx context.Context, p Principal, in enroll.RegisterInput, idempotencyKey string) (apigen.EnrollRegisterResponse, error) {
	if err := s.checkAddKeyCall(p, idempotencyKey); err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("api: begin add key finish: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := s.lockOrgForSession(ctx, tx, p, authz.PermissionNone)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	window, ok := s.addKeys.window(p.SessionID, now)
	if !ok {
		return apigen.EnrollRegisterResponse{}, ErrAddKeyRestart
	}
	v, err := loadOwnUnusedKeyEnroll(ctx, tx, p, window.proposalID)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	if v.Applied == nil {
		return apigen.EnrollRegisterResponse{}, ErrAddKeyRestart
	}
	resp, err := s.enroll.RegisterOwnKeyTx(ctx, tx, enroll.OwnKeyRegistration{
		Org: p.Org, PersonID: p.PersonID, ProposalID: window.proposalID,
		Challenge: window.challenge, At: now, Input: in,
	})
	if err != nil {
		return apigen.EnrollRegisterResponse{}, mapEnrollError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("api: commit add key finish: %w", err)
	}
	s.addKeys.dropWindow(p.SessionID, window)
	return resp, nil
}
