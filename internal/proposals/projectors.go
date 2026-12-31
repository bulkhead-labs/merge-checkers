package proposals

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Projectors returns the projections and validators of proposal events.
// Register them on the live event log and use the same set for Replay.
func Projectors() []events.Projector {
	return []events.Projector{
		proposalCreatedProjector{},
		proposalApprovedProjector{},
		proposalAppliedProjector{},
		proposalSupersededProjector{},
		proposalRejectedProjector{},
	}
}

// NewLog returns an event log with all proposal projectors registered.
func NewLog() *events.Log {
	return events.NewLog(Projectors()...)
}

func checkAppWriter(ev events.Event) error {
	if ev.Writer != facts.WriterApp {
		return fmt.Errorf("proposals: %s event writer %q is not %s", ev.Type, ev.Writer, facts.WriterApp)
	}
	return nil
}

func eventAt(ev events.Event) (time.Time, error) {
	t, err := time.Parse(events.AtLayout, ev.At)
	if err != nil {
		return time.Time{}, fmt.Errorf("proposals: %s event time: %w", ev.Type, err)
	}
	return t.UTC(), nil
}

type proposalCreatedProjector struct{}

func (proposalCreatedProjector) Types() []string { return []string{facts.TypeProposalCreated} }

func (proposalCreatedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeProposalCreated(ev.Body)
	if err != nil {
		return fmt.Errorf("proposal.created payload: %w", err)
	}
	if ev.Subject != p.ProposalID {
		return errors.New("proposal.created subject does not match proposal_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	if err := facts.ValidateProposalCreated(p, ev.Org, at); err != nil {
		return fmt.Errorf("proposal.created payload: %w", err)
	}
	basePolicy, err := facts.PolicyByHash(ctx, tx, ev.Org, p.Action.BasePolicyHash)
	if err != nil {
		return fmt.Errorf("proposal.created base policy: %w", err)
	}
	if err := facts.ValidateProposalClock(p, basePolicy, at); err != nil {
		return fmt.Errorf("proposal.created clock: %w", err)
	}
	_, quorum, err := EffectiveAdmins(ctx, tx, ev.Org, basePolicy, ev.Seq)
	if err != nil {
		return fmt.Errorf("proposal.created admins: %w", err)
	}
	if p.Action.Action == "policy.change" {
		if _, _, err := EffectiveAdmins(ctx, tx, ev.Org, *p.Policy, ev.Seq); err != nil {
			return fmt.Errorf("proposal.created new policy admins: %w", err)
		}
	}
	actionBody, err := jcs.Marshal(p.Action)
	if err != nil {
		return fmt.Errorf("proposal.created action bytes: %w", err)
	}
	sum := sha256.Sum256(actionBody)
	actionHash := hex.EncodeToString(sum[:])
	digest := base64.RawURLEncoding.EncodeToString(sum[:])
	idem := pgtype.Text{}
	if p.IdempotencyKey != "" {
		idem = pgtype.Text{String: p.IdempotencyKey, Valid: true}
	}
	return queries.New(tx).InsertProposal(ctx, queries.InsertProposalParams{
		OrgID:            ev.Org,
		ProposalID:       p.ProposalID,
		ActionType:       p.Action.Action,
		ActionBody:       actionBody,
		ActionHash:       actionHash,
		Digest:           digest,
		BasePolicyHash:   p.Action.BasePolicyHash,
		PolicyHash:       p.Action.PolicyHash,
		AppliesAt:        p.Action.AppliesAt,
		ExpiresAt:        p.Action.Expires,
		CreatedSeq:       ev.Seq,
		CreatedAt:        at,
		Status:           "pending",
		QuorumRequired:   int64(quorum),
		ProposerPersonID: p.ProposerPersonID,
		IdempotencyKey:   idem,
	})
}

type proposalApprovedProjector struct{}

func (proposalApprovedProjector) Types() []string { return []string{facts.TypeProposalApproved} }

func (proposalApprovedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeProposalApproved(ev.Body)
	if err != nil {
		return fmt.Errorf("proposal.approved payload: %w", err)
	}
	if ev.Subject != p.ProposalID {
		return errors.New("proposal.approved subject does not match proposal_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	row, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: ev.Org, ProposalID: p.ProposalID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("proposal.approved proposal does not exist")
		}
		return fmt.Errorf("proposal.approved load proposal: %w", err)
	}
	if row.Status != "pending" && row.Status != "approved" {
		return errors.New("proposal.approved proposal is not open")
	}
	if row.Digest != p.Digest {
		return errors.New("proposal.approved digest does not match the proposal digest")
	}
	if at.Unix() > row.ExpiresAt {
		return errors.New("proposal.approved is after the proposal expires")
	}
	if err := q.InsertProposalApproval(ctx, queries.InsertProposalApprovalParams{
		OrgID:        ev.Org,
		ProposalID:   p.ProposalID,
		PersonID:     p.PersonID,
		CredentialID: p.CredentialID,
		Digest:       p.Digest,
		SignedAt:     at,
		Seq:          ev.Seq,
	}); err != nil {
		return fmt.Errorf("proposal.approved insert approval: %w", err)
	}
	people, err := q.CountProposalApprovalPeople(ctx, queries.CountProposalApprovalPeopleParams{
		OrgID: ev.Org, ProposalID: p.ProposalID,
	})
	if err != nil {
		return fmt.Errorf("proposal.approved count people: %w", err)
	}
	if people >= row.QuorumRequired {
		n, err := q.MarkProposalApproved(ctx, queries.MarkProposalApprovedParams{
			OrgID: ev.Org, ProposalID: p.ProposalID,
		})
		if err != nil {
			return fmt.Errorf("proposal.approved mark approved: %w", err)
		}
		if row.Status == "pending" && n != 1 {
			return errors.New("proposal.approved proposal status moved")
		}
	}
	return nil
}

type proposalAppliedProjector struct{}

func (proposalAppliedProjector) Types() []string { return []string{facts.TypeProposalApplied} }

func (proposalAppliedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeProposalApplied(ev.Body)
	if err != nil {
		return fmt.Errorf("proposal.applied payload: %w", err)
	}
	if ev.Subject != p.ProposalID {
		return errors.New("proposal.applied subject does not match proposal_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	row, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: ev.Org, ProposalID: p.ProposalID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("proposal.applied proposal does not exist")
		}
		return fmt.Errorf("proposal.applied load proposal: %w", err)
	}
	if row.Status != "pending" && row.Status != "approved" {
		return errors.New("proposal.applied proposal is not open")
	}
	if row.Digest != p.Digest {
		return errors.New("proposal.applied digest does not match the proposal digest")
	}
	if at.Unix() < row.AppliesAt {
		return errors.New("proposal.applied precedes applies_at")
	}
	people, err := q.CountProposalApprovalPeople(ctx, queries.CountProposalApprovalPeopleParams{
		OrgID: ev.Org, ProposalID: p.ProposalID,
	})
	if err != nil {
		return fmt.Errorf("proposal.applied count people: %w", err)
	}
	if people < row.QuorumRequired {
		return errors.New("proposal.applied before quorum is met")
	}
	switch row.ActionType {
	case "policy.change":
		if p.PolicyHash != row.PolicyHash || p.PersonID != "" {
			return errors.New("proposal.applied policy.change effect does not match the action")
		}
	case "person.add":
		if p.PolicyHash != "" || p.PersonID == "" {
			return errors.New("proposal.applied person.add effect does not match the action")
		}
	case "key.enroll", "key.revoke":
		if p.PolicyHash != "" || p.PersonID != "" {
			return errors.New("proposal.applied effect must be empty for this action")
		}
	}
	n, err := q.MarkProposalApplied(ctx, queries.MarkProposalAppliedParams{
		OrgID:      ev.Org,
		ProposalID: p.ProposalID,
		AppliedSeq: pgtype.Int8{Int64: ev.Seq, Valid: true},
		AppliedAt:  pgtype.Timestamptz{Time: at, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("proposal.applied mark applied: %w", err)
	}
	if n != 1 {
		return errors.New("proposal.applied proposal is missing or closed")
	}
	return nil
}

type proposalSupersededProjector struct{}

func (proposalSupersededProjector) Types() []string { return []string{facts.TypeProposalSuperseded} }

func (proposalSupersededProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeProposalSuperseded(ev.Body)
	if err != nil {
		return fmt.Errorf("proposal.superseded payload: %w", err)
	}
	if ev.Subject != p.ProposalID {
		return errors.New("proposal.superseded subject does not match proposal_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	row, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: ev.Org, ProposalID: p.ProposalID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("proposal.superseded proposal does not exist")
		}
		return fmt.Errorf("proposal.superseded load proposal: %w", err)
	}
	if row.Status != "pending" && row.Status != "approved" {
		return errors.New("proposal.superseded proposal is not open")
	}
	n, err := q.MarkProposalSuperseded(ctx, queries.MarkProposalSupersededParams{
		OrgID:            ev.Org,
		ProposalID:       p.ProposalID,
		SupersededSeq:    pgtype.Int8{Int64: ev.Seq, Valid: true},
		SupersededAt:     pgtype.Timestamptz{Time: at, Valid: true},
		SupersededReason: pgtype.Text{String: p.Reason, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("proposal.superseded mark superseded: %w", err)
	}
	if n != 1 {
		return errors.New("proposal.superseded proposal is missing or closed")
	}
	return nil
}

type proposalRejectedProjector struct{}

func (proposalRejectedProjector) Types() []string { return []string{facts.TypeProposalRejected} }

func (proposalRejectedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeProposalRejected(ev.Body)
	if err != nil {
		return fmt.Errorf("proposal.rejected payload: %w", err)
	}
	if ev.Subject != p.Action.ProposalID {
		return errors.New("proposal.rejected subject does not match proposal_id")
	}
	if p.Action.Org != ev.Org {
		return errors.New("proposal.rejected action org does not match event org")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	if err := facts.ValidateRejectClock(p.Action, at); err != nil {
		return fmt.Errorf("proposal.rejected clock: %w", err)
	}
	q := queries.New(tx)
	row, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: ev.Org, ProposalID: ev.Subject})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("proposal.rejected proposal does not exist")
		}
		return fmt.Errorf("proposal.rejected load proposal: %w", err)
	}
	if row.Status != "pending" && row.Status != "approved" {
		return errors.New("proposal.rejected proposal is not open")
	}
	if row.Digest != p.Action.ProposalDigest {
		return errors.New("proposal.rejected digest does not match the proposal digest")
	}
	if row.Status == "pending" && at.Unix() > row.ExpiresAt {
		return errors.New("proposal.rejected is after the proposal expires")
	}
	n, err := q.MarkProposalRejected(ctx, queries.MarkProposalRejectedParams{
		OrgID:       ev.Org,
		ProposalID:  ev.Subject,
		RejectedSeq: pgtype.Int8{Int64: ev.Seq, Valid: true},
		RejectedAt:  pgtype.Timestamptz{Time: at, Valid: true},
		RejectedBy:  pgtype.Text{String: p.PersonID, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("proposal.rejected mark rejected: %w", err)
	}
	if n != 1 {
		return errors.New("proposal.rejected proposal is missing or closed")
	}
	return nil
}
