package facts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// RejectTTLSeconds is how long a reject action may be signed after it was made.
const RejectTTLSeconds int64 = 5 * 60

// ProposalRejected is the payload of a proposal.rejected event. Subject is the
// proposal id. Assertion is the API contract's WebAuthnAssertion wire shape.
type ProposalRejected struct {
	Action    engine.RejectAction `json:"action"`
	PersonID  string              `json:"person_id"`
	Assertion ReleaseAssertion    `json:"assertion"`
}

// ProposalRejectedEvent is a proposal.rejected payload with its event position
// and time. Its signature is not verified here: only internal/proposals does.
type ProposalRejectedEvent struct {
	Seq      int64
	At       time.Time
	Rejected ProposalRejected
}

// ValidateRejectAction checks that a is a well-formed reject action whose
// digest can be computed.
func ValidateRejectAction(a engine.RejectAction) error {
	if a.Action != engine.ActionProposalReject {
		return errors.New("action must be proposal.reject")
	}
	if !validProposalOrg(a.Org) {
		return errors.New("org is malformed")
	}
	if err := ValidateProposalID(a.ProposalID); err != nil {
		return err
	}
	if _, err := DecodeCanonicalBase64URL(a.ProposalDigest, 32, 32); err != nil {
		return fmt.Errorf("proposal_digest %v", err)
	}
	if _, err := DecodeCanonicalBase64URL(a.Nonce, 32, 32); err != nil {
		return fmt.Errorf("nonce %v", err)
	}
	if a.Expires < 1 || a.Expires > MaxSafeInteger {
		return errors.New("expires is out of range")
	}
	if _, err := a.Digest(); err != nil {
		return fmt.Errorf("action digest cannot be computed: %v", err)
	}
	return nil
}

// ValidateRejectClock checks that a reject recorded at at was signed within its
// lifetime: at or before expires, and no more than RejectTTLSeconds before it.
func ValidateRejectClock(a engine.RejectAction, at time.Time) error {
	if at.IsZero() {
		return errors.New("event time is required")
	}
	if at.Unix() > a.Expires || a.Expires-at.Unix() > RejectTTLSeconds {
		return errors.New("reject was signed outside its lifetime")
	}
	return nil
}

// ValidateProposalRejected validates a proposal.rejected payload.
func ValidateProposalRejected(p ProposalRejected) error {
	if err := ValidateRejectAction(p.Action); err != nil {
		return err
	}
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	raw, err := jcs.Marshal(p.Assertion)
	if err != nil {
		return fmt.Errorf("assertion: %v", err)
	}
	if _, err := DecodeReleaseAssertion(raw); err != nil {
		return fmt.Errorf("assertion: %v", err)
	}
	return nil
}

// DecodeProposalRejected strictly decodes and validates a proposal.rejected
// payload: exactly {action, person_id, assertion}, with exactly the fields of a
// reject action.
func DecodeProposalRejected(body []byte) (ProposalRejected, error) {
	var wire struct {
		Action    engine.RejectAction `json:"action"`
		PersonID  string              `json:"person_id"`
		Assertion json.RawMessage     `json:"assertion"`
	}
	err := decodePayloadChecked(body, []string{"action", "person_id", "assertion"}, &wire, func(obj map[string]any) error {
		action, ok := obj["action"].(map[string]any)
		if !ok {
			return errors.New("payload field \"action\" must be a JSON object")
		}
		// Named exactly: the JSON decoder alone would also accept a field name
		// in another case.
		required := []string{"action", "org", "proposal_id", "proposal_digest", "nonce", "expires"}
		if len(action) != len(required) {
			return fmt.Errorf("action has %d fields, want exactly %d", len(action), len(required))
		}
		for _, key := range required {
			if _, ok := action[key]; !ok {
				return fmt.Errorf("action missing field %q", key)
			}
		}
		if _, ok := obj["assertion"].(map[string]any); !ok {
			return errors.New("payload field \"assertion\" must be a JSON object")
		}
		return nil
	})
	if err != nil {
		return ProposalRejected{}, err
	}
	assertion, err := DecodeReleaseAssertion(wire.Assertion)
	if err != nil {
		return ProposalRejected{}, fmt.Errorf("assertion: %v", err)
	}
	p := ProposalRejected{Action: wire.Action, PersonID: wire.PersonID, Assertion: assertion}
	if err := ValidateProposalRejected(p); err != nil {
		return ProposalRejected{}, err
	}
	return p, nil
}

// LatestProposalRejected loads the single proposal.rejected event for
// proposalID and checks its row, payload, org and subject. It returns
// ErrNotFound when none exists and ErrInvalid when more than one exists or the
// one there is can't be read.
func LatestProposalRejected(ctx context.Context, tx pgx.Tx, org, proposalID string) (ProposalRejectedEvent, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeProposalRejected,
		Subject: proposalID,
	})
	if err != nil {
		return ProposalRejectedEvent{}, fmt.Errorf("facts: load proposal.rejected: %w", err)
	}
	if len(rows) == 0 {
		return ProposalRejectedEvent{}, fmt.Errorf("proposal.rejected %q: %w", proposalID, ErrNotFound)
	}
	if len(rows) > 1 {
		return ProposalRejectedEvent{}, fmt.Errorf("%w: facts: proposal %q has more than one proposal.rejected", ErrInvalid, proposalID)
	}
	row := rows[0]
	if err := verifyRow(row, org, TypeProposalRejected, proposalID, WriterApp); err != nil {
		return ProposalRejectedEvent{}, fmt.Errorf("facts: proposal.rejected seq %d: %w", row.Seq, err)
	}
	p, err := DecodeProposalRejected(row.Body)
	if err != nil {
		return ProposalRejectedEvent{}, fmt.Errorf("%w: facts: proposal.rejected seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.Action.Org != org || p.Action.ProposalID != proposalID {
		return ProposalRejectedEvent{}, fmt.Errorf("%w: facts: proposal.rejected seq %d action does not match the event", ErrInvalid, row.Seq)
	}
	return ProposalRejectedEvent{Seq: row.Seq, At: row.At.UTC(), Rejected: p}, nil
}
