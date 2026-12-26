package api

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/policydiff"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

const (
	// MaxPolicyDiffChanges is the most change records returned in
	// policy_diff.changes. Lower-risk records past the cap are counted in
	// omitted, so loosening changes are dropped last.
	MaxPolicyDiffChanges = 200
	// MaxPolicyDiffBytes bounds the encoded JSON length of policy_diff.changes
	// (the array brackets and separators included). Lower-risk records are
	// dropped first and counted in omitted; loosening is dropped last.
	MaxPolicyDiffBytes = 64 * 1024
)

// proposalEffect classifies a verified proposal action against its signed base
// policy and records the wait from the signed applies_at minus created_at,
// never from a live classification. The engine's current delay semantics apply
// every action type when change_delay_seconds is set, and there is no waiting
// by default.
func proposalEffect(v proposals.Verified) (apigen.ProposalEffect, error) {
	res, err := policydiff.Classify(v.BasePolicy, v.Action, v.Policy)
	if err != nil {
		return apigen.ProposalEffect{}, ErrChainInvalid
	}
	delay := v.Action.AppliesAt - v.CreatedAt.Unix()
	if delay < 0 {
		return apigen.ProposalEffect{}, ErrChainInvalid
	}
	return apigen.ProposalEffect{
		Kind:         apigen.PolicyEffect(res.Effect),
		Egress:       res.Egress,
		Waits:        delay > 0,
		DelaySeconds: delay,
	}, nil
}

func addOmitted(omitted *apigen.PolicyDiffOmitted, effect apigen.PolicyEffect) {
	switch effect {
	case apigen.Loosening:
		omitted.Loosening++
	case apigen.Tightening:
		omitted.Tightening++
	default:
		omitted.Neutral++
	}
}

func policyDiffChange(c policydiff.Change) apigen.PolicyDiffChange {
	return apigen.PolicyDiffChange{
		Path:        c.Path,
		Area:        c.Area,
		Effect:      apigen.PolicyEffect(c.Effect),
		Egress:      c.Egress,
		Summary:     c.Summary,
		Before:      c.Before,
		After:       c.After,
		BeforeBytes: c.BeforeBytes,
		AfterBytes:  c.AfterBytes,
		Truncated:   c.Truncated,
	}
}

// policyDiffCapsule bounds an already risk-ordered diff: at most
// MaxPolicyDiffChanges records and at most MaxPolicyDiffBytes of encoded
// changes JSON. Because Compare orders loosening+egress, loosening, other
// egress, tightening, neutral then path, dropping the tail drops lower-risk
// changes first and loosening last; every dropped record is counted in omitted.
func policyDiffCapsule(diff policydiff.Diff) ([]apigen.PolicyDiffChange, apigen.PolicyDiffOmitted) {
	changes := make([]apigen.PolicyDiffChange, 0, len(diff.Changes))
	var omitted apigen.PolicyDiffOmitted
	// A JSON array with no elements is "[]", two bytes. Each following record
	// adds its compact encoding plus a comma separator.
	used := 2
	dropped := false
	for _, c := range diff.Changes {
		if dropped || len(changes) >= MaxPolicyDiffChanges {
			dropped = true
			addOmitted(&omitted, apigen.PolicyEffect(c.Effect))
			continue
		}
		item := policyDiffChange(c)
		raw, err := json.Marshal(item)
		if err != nil {
			// Change fields are plain strings/bools/ints and always marshal;
			// if that ever changes, fail closed by dropping this and all
			// lower-risk records.
			dropped = true
			addOmitted(&omitted, apigen.PolicyEffect(c.Effect))
			continue
		}
		extra := len(raw)
		if len(changes) > 0 {
			extra++ // comma separator
		}
		if used+extra > MaxPolicyDiffBytes {
			dropped = true
			addOmitted(&omitted, apigen.PolicyEffect(c.Effect))
			continue
		}
		changes = append(changes, item)
		used += extra
	}
	return changes, omitted
}

// proposalPolicyDiff builds the bounded policy_diff response for policy.change
// proposals from the signed base and proposed policies; other actions return
// nil because they have no proposed policy document.
func proposalPolicyDiff(v proposals.Verified) (*apigen.ProposalPolicyDiff, error) {
	if v.Action.Action != "policy.change" {
		return nil, nil
	}
	if v.Policy == nil {
		return nil, ErrChainInvalid
	}
	diff := policydiff.Compare(v.BasePolicy, *v.Policy)
	changes, omitted := policyDiffCapsule(diff)
	return &apigen.ProposalPolicyDiff{
		BasePolicyHash: v.Action.BasePolicyHash,
		PolicyHash:     v.Action.PolicyHash,
		Changes:        changes,
		TotalChanges:   len(diff.Changes),
		Omitted:        omitted,
	}, nil
}

// GetProposalPolicy returns the verified full base and proposed policy
// documents tied to a policy.change proposal, by their signed hashes. Other
// actions, unknown ids and other-org ids are ErrNotFound; any tampered or
// mismatched fact is ErrChainInvalid.
func (s *Service) GetProposalPolicy(ctx context.Context, p Principal, proposalID string) (apigen.ProposalPolicy, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.ProposalPolicy{}, err
	}
	if err := facts.ValidateProposalID(proposalID); err != nil {
		return apigen.ProposalPolicy{}, ErrInvalidParameter
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.ProposalPolicy{}, fmt.Errorf("api: begin proposal policy read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.ProposalPolicy{}, err
	}
	v, err := proposals.LoadVerified(ctx, tx, p.Org, proposalID)
	if err != nil {
		return apigen.ProposalPolicy{}, mapProposalLoadError(err)
	}
	if v.Action.Action != "policy.change" || v.Policy == nil {
		return apigen.ProposalPolicy{}, ErrNotFound
	}
	if engine.HashPolicy(v.BasePolicy) != v.Action.BasePolicyHash ||
		engine.HashPolicy(*v.Policy) != v.Action.PolicyHash {
		return apigen.ProposalPolicy{}, ErrChainInvalid
	}
	baseDoc, err := policyDocument(v.BasePolicy)
	if err != nil {
		return apigen.ProposalPolicy{}, ErrChainInvalid
	}
	proposedDoc, err := policyDocument(*v.Policy)
	if err != nil {
		return apigen.ProposalPolicy{}, ErrChainInvalid
	}
	return apigen.ProposalPolicy{
		BasePolicyHash: v.Action.BasePolicyHash,
		PolicyHash:     v.Action.PolicyHash,
		Base:           baseDoc,
		Proposed:       proposedDoc,
	}, nil
}
