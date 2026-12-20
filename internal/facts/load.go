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

// LatestPolicy loads and verifies the org's latest policy.version event.
func LatestPolicy(ctx context.Context, tx pgx.Tx, org string) (engine.Policy, string, error) {
	q := queries.New(tx)
	policyRow, err := q.LatestEventByType(ctx, queries.LatestEventByTypeParams{
		OrgID: org,
		Type:  TypePolicyVersion,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return engine.Policy{}, "", fmt.Errorf("policy.version for org %q: %w", org, ErrNotFound)
		}
		return engine.Policy{}, "", fmt.Errorf("facts: load policy.version: %w", err)
	}
	if err := verifyRow(policyRow, org, TypePolicyVersion, "", WriterApp); err != nil {
		return engine.Policy{}, "", fmt.Errorf("facts: policy.version seq %d: %w", policyRow.Seq, err)
	}
	var pv PolicyVersion
	if err := decodePayload(policyRow.Body, []string{"policy"}, &pv); err != nil {
		return engine.Policy{}, "", fmt.Errorf("facts: policy.version seq %d payload: %w", policyRow.Seq, err)
	}
	if got := engine.HashPolicy(pv.Policy); got == "" || got != policyRow.Subject {
		return engine.Policy{}, "", fmt.Errorf("facts: policy.version seq %d payload hash does not match subject", policyRow.Seq)
	}
	return pv.Policy, policyRow.Subject, nil
}

// LatestSnapshot loads and verifies the latest pr.snapshot for (repo, pr).
func LatestSnapshot(ctx context.Context, tx pgx.Tx, org, repo string, pr int64) (PRSnapshot, error) {
	snapSubject := fmt.Sprintf("%s#%d", repo, pr)
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePRSnapshot,
		Subject: snapSubject,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PRSnapshot{}, fmt.Errorf("pr.snapshot %q: %w", snapSubject, ErrNotFound)
		}
		return PRSnapshot{}, fmt.Errorf("facts: load pr.snapshot: %w", err)
	}
	if err := verifyRow(row, org, TypePRSnapshot, snapSubject, WriterApp); err != nil {
		return PRSnapshot{}, fmt.Errorf("facts: pr.snapshot seq %d: %w", row.Seq, err)
	}
	var snap PRSnapshot
	if err := decodePayload(row.Body, []string{"repo", "pr", "head", "base", "entries", "links", "complete", "initiators"}, &snap); err != nil {
		return PRSnapshot{}, fmt.Errorf("facts: pr.snapshot seq %d payload: %w", row.Seq, err)
	}
	if snap.Repo != repo || snap.PR != pr {
		return PRSnapshot{}, fmt.Errorf("facts: pr.snapshot seq %d repo/pr does not match subject", row.Seq)
	}
	return snap, nil
}

// LatestInput loads and verifies the latest pr.input for (repo, pr).
func LatestInput(ctx context.Context, tx pgx.Tx, org, repo string, pr int64) (PRInput, error) {
	subject := fmt.Sprintf("%s#%d", repo, pr)
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePRInput,
		Subject: subject,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PRInput{}, fmt.Errorf("pr.input %q: %w", subject, ErrNotFound)
		}
		return PRInput{}, fmt.Errorf("facts: load pr.input: %w", err)
	}
	if err := verifyRow(row, org, TypePRInput, subject, WriterApp); err != nil {
		return PRInput{}, fmt.Errorf("facts: pr.input seq %d: %w", row.Seq, err)
	}
	var in PRInput
	if err := decodePayload(row.Body, []string{"repo", "pr", "head", "base", "input_hash", "complete", "readable", "reasons"}, &in); err != nil {
		return PRInput{}, fmt.Errorf("facts: pr.input seq %d payload: %w", row.Seq, err)
	}
	if in.Repo != repo || in.PR != pr {
		return PRInput{}, fmt.Errorf("facts: pr.input seq %d repo/pr does not match subject", row.Seq)
	}
	if err := ValidatePRInput(in); err != nil {
		return PRInput{}, fmt.Errorf("facts: pr.input seq %d payload: %w", row.Seq, err)
	}
	return in, nil
}

var validReasons = map[string]bool{
	ReasonBinary:               true,
	ReasonBudget:               true,
	ReasonDiffTooLarge:         true,
	ReasonDiffUnavailable:      true,
	ReasonFilesTruncated:       true,
	ReasonInvalidPath:          true,
	ReasonInitiatorsTruncated:  true,
	ReasonLinkLoop:             true,
	ReasonLinksTruncated:       true,
	ReasonMergeBaseUnavailable: true,
	ReasonTooLarge:             true,
}

// ValidatePRInput enforces the pr.input hash shape and sorted closed-enum
// reason list.
func ValidatePRInput(in PRInput) error {
	if in.Reasons == nil {
		return errors.New("reasons must be an array")
	}
	if len(in.InputHash) != 64 {
		return errors.New("input_hash must be 64 lowercase hex characters")
	}
	for _, c := range in.InputHash {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("input_hash must be 64 lowercase hex characters")
		}
	}
	for i, r := range in.Reasons {
		if !validReasons[r] {
			return fmt.Errorf("unknown reason %q", r)
		}
		if i > 0 && !(in.Reasons[i-1] < r) {
			return errors.New("reasons must be sorted and unique")
		}
	}
	return nil
}

// LoadInput reads only the rows the signer needs for req in one transaction:
// the org's latest policy.version, the latest pr.snapshot for (repo, pr), and
// the verdict.recorded and release.recorded rows for the decision id. Every
// row's hash, copied columns, writer and strict payload are checked; any
// failure is an error, never a skip.
func LoadInput(ctx context.Context, tx pgx.Tx, org string, req Request) (Input, error) {
	pv, policyHash, err := LatestPolicy(ctx, tx, org)
	if err != nil {
		return Input{}, err
	}
	if policyHash != req.PolicyHash {
		return Input{}, ErrStale
	}
	snap, err := LatestSnapshot(ctx, tx, org, req.Repo, req.PR)
	if err != nil {
		return Input{}, err
	}
	if snap.Head != req.Head || snap.Base != req.Base {
		return Input{}, ErrStale
	}

	q := queries.New(tx)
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
		Policy:     pv,
		PolicyHash: policyHash,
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
