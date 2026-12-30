package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Projectors returns the projections and validators of release events.
// Register them on the live event log and use the same set for Replay.
func Projectors() []events.Projector {
	return []events.Projector{
		releaseRequestedProjector{},
		releaseRecordedValidator{},
		denyRecordedValidator{},
	}
}

// NewLog returns an event log with all release projectors registered.
func NewLog() *events.Log {
	return events.NewLog(Projectors()...)
}

func checkAppWriter(ev events.Event) error {
	if ev.Writer != facts.WriterApp {
		return fmt.Errorf("release: %s event writer %q is not %s", ev.Type, ev.Writer, facts.WriterApp)
	}
	return nil
}

func eventAt(ev events.Event) (time.Time, error) {
	t, err := time.Parse(events.AtLayout, ev.At)
	if err != nil {
		return time.Time{}, fmt.Errorf("release: %s event time: %w", ev.Type, err)
	}
	return t.UTC(), nil
}

type releaseRequestedProjector struct{}

func (releaseRequestedProjector) Types() []string { return []string{facts.TypeReleaseRequested} }

func (releaseRequestedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeReleaseRequested(ev.Body)
	if err != nil {
		return fmt.Errorf("release.requested payload: %w", err)
	}
	if ev.Subject != p.ReleaseRequestID {
		return errors.New("release.requested subject does not match release_request_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	if err := facts.ValidateReleaseRequested(p, ev.Org, at); err != nil {
		return fmt.Errorf("release.requested payload: %w", err)
	}
	return queries.New(tx).InsertReleaseRequest(ctx, queries.InsertReleaseRequestParams{
		OrgID:            ev.Org,
		ReleaseRequestID: p.ReleaseRequestID,
		DecisionID:       p.Action.Decision,
		Repo:             p.Action.Repo,
		Pr:               p.Action.PR,
		HeadSha:          p.Action.Head,
		BaseSha:          p.Action.Base,
		BaseRef:          p.Action.BaseRef,
		PolicyHash:       p.Action.PolicyHash,
		Nonce:            p.Action.Nonce,
		Expires:          p.Action.Expires,
		CreatedSeq:       ev.Seq,
		CreatedAt:        at,
	})
}

type releaseRecordedValidator struct{}

func (releaseRecordedValidator) Types() []string { return []string{facts.TypeReleaseRecorded} }

func (releaseRecordedValidator) Apply(_ context.Context, _ pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	rec, err := facts.DecodeReleaseRecorded(ev.Body)
	if err != nil {
		return fmt.Errorf("release.recorded payload: %w", err)
	}
	if rec.Action.Org != ev.Org {
		return errors.New("release.recorded action org does not match event org")
	}
	if ev.Subject != rec.Action.Decision {
		return errors.New("release.recorded subject does not match action decision")
	}
	if _, err := eventAt(ev); err != nil {
		return err
	}
	return nil
}

type denyRecordedValidator struct{}

func (denyRecordedValidator) Types() []string { return []string{facts.TypeDenyRecorded} }

func (denyRecordedValidator) Apply(_ context.Context, _ pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	rec, err := facts.DecodeDenyRecorded(ev.Body)
	if err != nil {
		return fmt.Errorf("deny.recorded payload: %w", err)
	}
	if rec.Action.Org != ev.Org {
		return errors.New("deny.recorded action org does not match event org")
	}
	if ev.Subject != facts.DenySubject(rec.Action.Repo, rec.Action.PR) {
		return errors.New("deny.recorded subject does not match action repo and pr")
	}
	_, err = eventAt(ev)
	return err
}
