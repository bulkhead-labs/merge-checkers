package release

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// DraftReleaseRequested builds a release.requested draft with subject
// release_request_id. The caller sets Draft.At and validates the event-relative
// expiry when appending; the writer validates both.
func DraftReleaseRequested(actor string, p facts.ReleaseRequested) (events.Draft, error) {
	if err := facts.ValidateReleaseRequestID(p.ReleaseRequestID); err != nil {
		return events.Draft{}, err
	}
	if err := facts.ValidateReleaseAction(p.Action); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeReleaseRequested,
		Actor:   actor,
		Subject: p.ReleaseRequestID,
		Payload: p,
	}, nil
}

// DraftDenyRecorded builds a deny.recorded draft with subject "<repo>#<pr>" and
// exactly one assertion in the WebAuthnAssertion wire shape.
func DraftDenyRecorded(actor string, action engine.DenyAction, assertion facts.ReleaseAssertion) (events.Draft, error) {
	if err := facts.ValidateDenyAction(action); err != nil {
		return events.Draft{}, err
	}
	raw, err := jcs.Marshal(assertion)
	if err != nil {
		return events.Draft{}, fmt.Errorf("release: marshal assertion: %w", err)
	}
	if _, err := facts.DecodeReleaseAssertion(raw); err != nil {
		return events.Draft{}, fmt.Errorf("release: assertion: %w", err)
	}
	return events.Draft{
		Type:    facts.TypeDenyRecorded,
		Actor:   actor,
		Subject: facts.DenySubject(action.Repo, action.PR),
		Payload: facts.DenyRecorded{Action: action, Assertions: []json.RawMessage{raw}},
	}, nil
}

// DraftReleaseRecorded builds a release.recorded draft with subject
// decisionID and exactly one assertion in the WebAuthnAssertion wire shape.
func DraftReleaseRecorded(actor, decisionID string, action engine.ReleaseAction, assertion facts.ReleaseAssertion) (events.Draft, error) {
	if err := facts.ValidateReleaseAction(action); err != nil {
		return events.Draft{}, err
	}
	if action.Decision != decisionID {
		return events.Draft{}, errors.New("release: action decision does not match release.recorded subject")
	}
	raw, err := jcs.Marshal(assertion)
	if err != nil {
		return events.Draft{}, fmt.Errorf("release: marshal assertion: %w", err)
	}
	if _, err := facts.DecodeReleaseAssertion(raw); err != nil {
		return events.Draft{}, fmt.Errorf("release: assertion: %w", err)
	}
	return events.Draft{
		Type:    facts.TypeReleaseRecorded,
		Actor:   actor,
		Subject: decisionID,
		Payload: facts.ReleaseRecorded{
			Action:     action,
			Assertions: []json.RawMessage{json.RawMessage(raw)},
		},
	}, nil
}
