package enroll

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// verifyInviteProposal re-loads and verifies the proposal bound to a
// proposal-authorized invite. It must be applied, an allowed type (person.add
// with first_key or key.enroll) and for the invite's person. Bootstrap invites
// have no proposal_id and return found=false. Any mismatch or tampered fact is
// ErrChainInvalid.
func verifyInviteProposal(ctx context.Context, tx pgx.Tx, inv queries.EnrollInvite) (proposals.Verified, bool, error) {
	if !inv.ProposalID.Valid {
		return proposals.Verified{}, false, nil
	}
	proposalID := inv.ProposalID.String
	if err := facts.ValidateProposalID(proposalID); err != nil {
		return proposals.Verified{}, true, fmt.Errorf("%w: invite proposal_id", ErrChainInvalid)
	}
	v, err := proposals.LoadVerified(ctx, tx, inv.OrgID, proposalID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return proposals.Verified{}, true, fmt.Errorf("%w: invite proposal", ErrChainInvalid)
		}
		return proposals.Verified{}, true, fmt.Errorf("enroll: load invite proposal: %w", err)
	}
	if v.Applied == nil {
		return proposals.Verified{}, true, fmt.Errorf("%w: invite proposal is not applied", ErrChainInvalid)
	}
	switch v.Action.Action {
	case "person.add":
		if !v.Action.FirstKey || v.Applied.Applied.PersonID == "" ||
			v.Applied.Applied.PersonID != inv.PersonID {
			return proposals.Verified{}, true, fmt.Errorf("%w: person.add proposal does not match the invite person or first_key", ErrChainInvalid)
		}
	case "key.enroll":
		if v.Action.PersonID != inv.PersonID {
			return proposals.Verified{}, true, fmt.Errorf("%w: key.enroll proposal does not match the invite person", ErrChainInvalid)
		}
	default:
		return proposals.Verified{}, true, fmt.Errorf("%w: invite proposal action is not allowed", ErrChainInvalid)
	}
	return v, true, nil
}

// expectedUnlinkedInviteLogin derives the approved GitHub login from the
// signed proposal bound to an invite: the signed person.add login, or for a
// key.enroll invite the login approved by the person's applied person.add.
func expectedUnlinkedInviteLogin(ctx context.Context, tx pgx.Tx, inv queries.EnrollInvite, v proposals.Verified) (string, error) {
	switch v.Action.Action {
	case "person.add":
		return v.Action.GitHubLogin, nil
	case "key.enroll":
		login, err := proposals.ApprovedLogin(ctx, tx, inv.OrgID, inv.PersonID)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrInvalid) {
				return "", fmt.Errorf("%w: key.enroll invite has no approved person.add login", ErrChainInvalid)
			}
			return "", fmt.Errorf("enroll: load approved login: %w", err)
		}
		return login, nil
	default:
		return "", fmt.Errorf("%w: unsupported invite proposal action", ErrChainInvalid)
	}
}
