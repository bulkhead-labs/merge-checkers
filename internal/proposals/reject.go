package proposals

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// ErrOwnRemoval means a person tried to reject a change that revokes one of
// their own keys or takes them off the admin list. Nobody can reject
// that for themselves: otherwise a stolen key could keep blocking its own removal.
var ErrOwnRemoval = errors.New("proposals: change removes the rejecter's own key or admin place")

// CheckRejecter reports whether personID may reject v, on top of CheckApprover
// for the key they sign with. It compares people, not keys, so a second key of
// the same person is refused too. A change whose effect on the rejecter isn't
// known here is refused. Pure, and uses only facts fixed at proposal creation,
// so every later read gives the same answer.
func CheckRejecter(v Verified, personID string) error {
	switch v.Action.Action {
	case "person.add", "key.enroll":
		return nil
	case "key.revoke":
		if v.RevokedKeyOwner == "" {
			return errors.New("the owner of the key to revoke is not known")
		}
		if v.RevokedKeyOwner == personID {
			return ErrOwnRemoval
		}
		return nil
	case "policy.change":
		if slices.Contains(v.Admins, personID) && !slices.Contains(v.NewAdmins, personID) {
			return ErrOwnRemoval
		}
		return nil
	default:
		return errors.New("a change of this kind can't be rejected")
	}
}

// verifyStoredReject checks a proposal.rejected fact exactly as finishing a
// reject does: it names this change, was signed within its lifetime while the
// change was still open, and the signer was allowed to reject it. v must hold
// the proposal's verified approvals.
func verifyStoredReject(ctx context.Context, tx pgx.Tx, org string, v Verified, ev facts.ProposalRejectedEvent, vc *verifyContext) error {
	p := ev.Rejected
	if p.Action.Org != org || p.Action.ProposalID != v.Row.ProposalID || p.Action.ProposalDigest != v.Digest {
		return invalidf("proposal.rejected seq %d is for another change", ev.Seq)
	}
	if ev.Seq <= v.Row.CreatedSeq {
		return invalidf("proposal.rejected seq does not follow proposal.created")
	}
	for _, a := range v.Approvals {
		if a.Seq >= ev.Seq {
			return invalidf("proposal.approved seq %d follows proposal.rejected", a.Seq)
		}
	}
	if err := facts.ValidateRejectClock(p.Action, ev.At); err != nil {
		return invalidf("proposal.rejected seq %d: %v", ev.Seq, err)
	}
	if v.ApprovedPeople < v.QuorumRequired && ev.At.Unix() > v.Action.Expires {
		return invalidf("proposal.rejected seq %d is after the proposal expired", ev.Seq)
	}
	digest, err := p.Action.Digest()
	if err != nil {
		return invalidf("proposal.rejected seq %d digest: %v", ev.Seq, err)
	}
	enrolled, err := verifyStoredAssertion(ctx, tx, org, vc, storedAssertion{
		what: "reject", personID: p.PersonID, assertion: p.Assertion,
		purpose: facts.PurposeReject, action: v.Row.ProposalID, nonce: p.Action.Nonce,
		digest: digest, seq: ev.Seq,
	})
	if err != nil {
		return err
	}
	if err := CheckApprover(v, enrolled, ev.At); err != nil {
		return invalidf("reject: %v", err)
	}
	if err := CheckRejecter(v, enrolled.PersonID); err != nil {
		return invalidf("reject: %v", err)
	}
	return nil
}
