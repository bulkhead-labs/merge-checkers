package proposals

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

var (
	// ErrStaleBase means the current policy hash no longer equals the
	// proposal's signed base_policy_hash.
	ErrStaleBase = errors.New("proposals: base policy is stale")
	// ErrPrecondition means an apply precondition failed (for example the
	// key.revoke target is already revoked or person.add login is already
	// linked).
	ErrPrecondition = errors.New("proposals: apply precondition failed")
	// ErrNotReady means the proposal is not approved or its applies_at is in
	// the future.
	ErrNotReady = errors.New("proposals: proposal is not ready to apply")
)

// ApplyOutcome identifies the effect created by applying a proposal.
type ApplyOutcome struct {
	NewPolicyHash string
	NewPersonID   string
}

// Apply applies one approved, due proposal in tx: it appends the effect event
// (policy.version, person.added or credential.revoked; nothing else for
// key.enroll), appends proposal.applied and, for a new policy.version,
// supersedes every other open proposal whose base policy hash differs. All
// events and projections commit or roll back together in tx. The caller holds
// the org head lock and commits tx.
func Apply(ctx context.Context, tx pgx.Tx, log *events.Log, org, actor string, now time.Time, v Verified) (ApplyOutcome, error) {
	if v.Action.AppliesAt > now.Unix() {
		return ApplyOutcome{}, ErrNotReady
	}
	if v.ApprovedPeople < v.QuorumRequired {
		return ApplyOutcome{}, ErrNotReady
	}
	if v.Applied != nil || v.Superseded != nil {
		return ApplyOutcome{}, ErrNotReady
	}
	_, latestHash, err := facts.LatestPolicy(ctx, tx, org)
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("proposals: apply load latest policy: %w", err)
	}
	if latestHash != v.Action.BasePolicyHash {
		return ApplyOutcome{}, ErrStaleBase
	}
	now = now.UTC().Truncate(time.Microsecond)
	lg := logAt(log, now)
	writer := NewWriter(lg)
	kw := keys.NewWriter(lg)
	var outcome ApplyOutcome
	var applied facts.ProposalApplied
	applied.ProposalID = v.Row.ProposalID
	applied.Digest = v.Digest

	switch v.Action.Action {
	case "policy.change":
		if v.Policy == nil || engine.HashPolicy(*v.Policy) != v.Action.PolicyHash {
			return ApplyOutcome{}, fmt.Errorf("%w: policy.change has no matching new policy", facts.ErrInvalid)
		}
		if v.Action.PolicyHash == latestHash {
			return ApplyOutcome{}, ErrStaleBase
		}
		// A policy hash may only be installed once: replaying a previously
		// used policy would collide with the policy_versions projection. Treat
		// it as an apply precondition so the proposal is superseded instead
		// of poisoning immediate apply or the sweep.
		if _, err := facts.PolicyByHash(ctx, tx, org, v.Action.PolicyHash); err == nil {
			return ApplyOutcome{}, ErrPrecondition
		} else if !errors.Is(err, facts.ErrNotFound) {
			return ApplyOutcome{}, fmt.Errorf("proposals: check existing policy.version: %w", err)
		}
		if _, _, err := EffectiveAdmins(ctx, tx, org, *v.Policy, 0); err != nil {
			if errors.Is(err, ErrInvalidAdmins) {
				return ApplyOutcome{}, ErrPrecondition
			}
			return ApplyOutcome{}, fmt.Errorf("proposals: validate new policy admins: %w", err)
		}
		if _, err := lg.Append(ctx, tx, org, events.Draft{
			Type:    facts.TypePolicyVersion,
			Actor:   actor,
			Subject: v.Action.PolicyHash,
			Payload: facts.PolicyVersion{Policy: *v.Policy},
			At:      now,
		}); err != nil {
			return ApplyOutcome{}, fmt.Errorf("proposals: append policy.version: %w", err)
		}
		applied.PolicyHash = v.Action.PolicyHash
		outcome.NewPolicyHash = v.Action.PolicyHash
	case "person.add":
		q := queries.New(tx)
		if _, err := q.GetPersonByGitHubLogin(ctx, queries.GetPersonByGitHubLoginParams{
			OrgID: org, Column2: v.Action.GitHubLogin,
		}); err == nil {
			return ApplyOutcome{}, ErrPrecondition
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ApplyOutcome{}, fmt.Errorf("proposals: check person.add login: %w", err)
		}
		personID, err := keys.NewPersonID()
		if err != nil {
			return ApplyOutcome{}, err
		}
		if _, err := kw.AddPerson(ctx, tx, org, actor, personID, v.Action.Roles); err != nil {
			return ApplyOutcome{}, fmt.Errorf("proposals: append person.added: %w", err)
		}
		applied.PersonID = personID
		outcome.NewPersonID = personID
	case "key.revoke":
		state, err := facts.LoadCredentialState(ctx, tx, org, v.Action.CredentialID)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) {
				return ApplyOutcome{}, ErrPrecondition
			}
			return ApplyOutcome{}, err
		}
		if state.Revoked {
			return ApplyOutcome{}, ErrPrecondition
		}
		if _, err := kw.RevokeCredential(ctx, tx, org, actor, v.Action.CredentialID); err != nil {
			return ApplyOutcome{}, fmt.Errorf("proposals: append credential.revoked: %w", err)
		}
	case "key.enroll":
		// key.enroll authorizes a later enrollment invite; applying it only
		// records the proposal.applied marker.
	default:
		return ApplyOutcome{}, fmt.Errorf("%w: unknown proposal action %q", facts.ErrInvalid, v.Action.Action)
	}
	if _, err := writer.AppendProposalApplied(ctx, tx, org, actor, applied, now); err != nil {
		return ApplyOutcome{}, fmt.Errorf("proposals: append proposal.applied: %w", err)
	}

	if v.Action.Action == "policy.change" {
		openRows, err := queries.New(tx).ListOpenProposalsForOrg(ctx, org)
		if err != nil {
			return ApplyOutcome{}, fmt.Errorf("proposals: list open proposals: %w", err)
		}
		for _, row := range openRows {
			if row.ProposalID == v.Row.ProposalID {
				continue
			}
			other, _, err := facts.LoadProposalCreated(ctx, tx, org, row.ProposalID, row.CreatedSeq)
			if err != nil {
				return ApplyOutcome{}, err
			}
			if other.Action.BasePolicyHash == v.Action.PolicyHash {
				continue
			}
			if _, err := writer.AppendProposalSuperseded(ctx, tx, org, actor, facts.ProposalSuperseded{
				ProposalID: row.ProposalID,
				Reason:     facts.SupersededStaleBase,
			}, now); err != nil {
				return ApplyOutcome{}, fmt.Errorf("proposals: append superseded %s: %w", row.ProposalID, err)
			}
		}
	}
	return outcome, nil
}
