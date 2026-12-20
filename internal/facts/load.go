package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// LoadInput reads only the rows the signer needs for req in one transaction:
// the org's latest policy.version, the latest pr.snapshot for (repo, pr), and
// the verdict.recorded and release.recorded rows for the decision id. Every
// row's hash, copied columns, writer and strict payload are checked; any
// failure is an error, never a skip.
func LoadInput(ctx context.Context, tx pgx.Tx, org string, req Request) (Input, error) {
	q := queries.New(tx)

	policyRow, err := q.LatestEventByType(ctx, queries.LatestEventByTypeParams{
		OrgID: org,
		Type:  TypePolicyVersion,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Input{}, fmt.Errorf("policy.version for org %q: %w", org, ErrNotFound)
		}
		return Input{}, fmt.Errorf("facts: load policy.version: %w", err)
	}
	if err := verifyRow(policyRow, org, TypePolicyVersion, "", WriterApp); err != nil {
		return Input{}, fmt.Errorf("facts: policy.version seq %d: %w", policyRow.Seq, err)
	}
	var pv PolicyVersion
	if err := decodePayload(policyRow.Body, []string{"policy"}, &pv); err != nil {
		return Input{}, fmt.Errorf("facts: policy.version seq %d payload: %w", policyRow.Seq, err)
	}
	if got := engine.HashPolicy(pv.Policy); got == "" || got != policyRow.Subject {
		return Input{}, fmt.Errorf("facts: policy.version seq %d payload hash does not match subject", policyRow.Seq)
	}
	if policyRow.Subject != req.PolicyHash {
		return Input{}, ErrStale
	}

	snapSubject := fmt.Sprintf("%s#%d", req.Repo, req.PR)
	snapRow, err := q.LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePRSnapshot,
		Subject: snapSubject,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Input{}, fmt.Errorf("pr.snapshot %q: %w", snapSubject, ErrNotFound)
		}
		return Input{}, fmt.Errorf("facts: load pr.snapshot: %w", err)
	}
	if err := verifyRow(snapRow, org, TypePRSnapshot, snapSubject, WriterApp); err != nil {
		return Input{}, fmt.Errorf("facts: pr.snapshot seq %d: %w", snapRow.Seq, err)
	}
	var snap PRSnapshot
	if err := decodePayload(snapRow.Body, []string{"repo", "pr", "head", "base", "entries", "links", "complete", "initiators"}, &snap); err != nil {
		return Input{}, fmt.Errorf("facts: pr.snapshot seq %d payload: %w", snapRow.Seq, err)
	}
	if snap.Repo != req.Repo || snap.PR != req.PR {
		return Input{}, fmt.Errorf("facts: pr.snapshot seq %d repo/pr does not match subject", snapRow.Seq)
	}
	if snap.Head != req.Head || snap.Base != req.Base {
		return Input{}, ErrStale
	}

	verdictRows, err := q.EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeVerdictRecorded,
		Subject: req.DecisionID,
	})
	if err != nil {
		return Input{}, fmt.Errorf("facts: load verdict.recorded: %w", err)
	}
	verdicts := make([]engine.Verdict, 0, len(verdictRows))
	for _, row := range verdictRows {
		if err := verifyRow(row, org, TypeVerdictRecorded, req.DecisionID, WriterApp); err != nil {
			return Input{}, fmt.Errorf("facts: verdict.recorded seq %d: %w", row.Seq, err)
		}
		var v engine.Verdict
		if err := decodePayload(row.Body, []string{"check", "decision", "kind", "at", "run"}, &v); err != nil {
			return Input{}, fmt.Errorf("facts: verdict.recorded seq %d payload: %w", row.Seq, err)
		}
		verdicts = append(verdicts, v)
	}

	releaseRows, err := q.EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeReleaseRecorded,
		Subject: req.DecisionID,
	})
	if err != nil {
		return Input{}, fmt.Errorf("facts: load release.recorded: %w", err)
	}
	releases := make([]ReleaseRecord, 0, len(releaseRows))
	for _, row := range releaseRows {
		if err := verifyRow(row, org, TypeReleaseRecorded, req.DecisionID, WriterApp); err != nil {
			return Input{}, fmt.Errorf("facts: release.recorded seq %d: %w", row.Seq, err)
		}
		var rec ReleaseRecord
		if err := decodePayload(row.Body, []string{"action", "assertions"}, &rec); err != nil {
			return Input{}, fmt.Errorf("facts: release.recorded seq %d payload: %w", row.Seq, err)
		}
		releases = append(releases, rec)
	}

	return Input{
		Policy:     pv.Policy,
		PolicyHash: policyRow.Subject,
		Snapshot:   snap,
		Verdicts:   verdicts,
		Releases:   releases,
	}, nil
}

func verifyRow(row queries.Event, wantOrg, wantType, wantSubject, wantWriter string) error {
	if len(row.PrevHash) != 32 || len(row.Hash) != 32 {
		return errors.New("hash lengths are not 32 bytes")
	}
	var prev [32]byte
	copy(prev[:], row.PrevHash)
	got := events.Hash(prev, row.Body)
	if !bytes.Equal(got[:], row.Hash) {
		return errors.New("row hash does not match prev_hash and body")
	}
	env, err := events.Decode(row.Body)
	if err != nil {
		return fmt.Errorf("decode body: %w", err)
	}
	if row.OrgID != env.Org || row.OrgID != wantOrg ||
		row.Seq != env.Seq ||
		row.Type != env.Type || row.Type != wantType ||
		row.Actor != env.Actor ||
		row.Subject != env.Subject || (wantSubject != "" && row.Subject != wantSubject) ||
		row.Writer != env.Writer {
		return errors.New("copied columns do not match body")
	}
	at, err := time.Parse(events.AtLayout, env.At)
	if err != nil || !row.At.Equal(at) {
		return errors.New("at column does not match body")
	}
	if env.Writer != wantWriter {
		return fmt.Errorf("unexpected writer %q, want %q", env.Writer, wantWriter)
	}
	return nil
}

// DecodePayload strictly decodes an event payload with exactly the required
// fields into out, rejecting unknown fields and trailing data.
func DecodePayload(body []byte, required []string, out any) error {
	return decodePayload(body, required, out)
}

func decodePayload(body []byte, required []string, out any) error {
	env, err := events.Decode(body)
	if err != nil {
		return err
	}
	obj, ok := env.Payload.(map[string]any)
	if !ok {
		return errors.New("payload is not an object")
	}
	if len(obj) != len(required) {
		return fmt.Errorf("payload has %d fields, want exactly %d", len(obj), len(required))
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("payload missing field %q", key)
		}
	}
	raw, err := jcs.Marshal(obj)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value after payload")
		}
		return err
	}
	return nil
}
