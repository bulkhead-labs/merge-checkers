package proposals

import (
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// DraftProposalCreated builds a proposal.created draft with subject
// proposal_id. The caller sets Draft.At and validates the event-relative clock
// bounds when appending; the writer validates both.
func DraftProposalCreated(actor string, p facts.ProposalCreated) (events.Draft, error) {
	if err := facts.ValidateProposalID(p.ProposalID); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeProposalCreated,
		Actor:   actor,
		Subject: p.ProposalID,
		Payload: p,
	}, nil
}

// DraftProposalApproved builds a proposal.approved draft with subject
// proposal_id.
func DraftProposalApproved(actor string, p facts.ProposalApproved) (events.Draft, error) {
	if err := facts.ValidateProposalApproved(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeProposalApproved,
		Actor:   actor,
		Subject: p.ProposalID,
		Payload: p,
	}, nil
}

// DraftProposalApplied builds a proposal.applied draft with subject
// proposal_id.
func DraftProposalApplied(actor string, p facts.ProposalApplied) (events.Draft, error) {
	if err := facts.ValidateProposalApplied(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeProposalApplied,
		Actor:   actor,
		Subject: p.ProposalID,
		Payload: p,
	}, nil
}

// DraftProposalSuperseded builds a proposal.superseded draft with subject
// proposal_id.
func DraftProposalSuperseded(actor string, p facts.ProposalSuperseded) (events.Draft, error) {
	if err := facts.ValidateProposalSuperseded(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeProposalSuperseded,
		Actor:   actor,
		Subject: p.ProposalID,
		Payload: p,
	}, nil
}

// DraftProposalRejected builds a proposal.rejected draft with subject
// proposal_id.
func DraftProposalRejected(actor string, p facts.ProposalRejected) (events.Draft, error) {
	if err := facts.ValidateProposalRejected(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeProposalRejected,
		Actor:   actor,
		Subject: p.Action.ProposalID,
		Payload: p,
	}, nil
}
