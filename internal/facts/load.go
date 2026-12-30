package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// LatestPolicy loads and verifies the org's latest policy.version event.
func LatestPolicy(ctx context.Context, tx pgx.Tx, org string) (engine.Policy, string, error) {
	policy, hash, _, err := LatestPolicyWithSeq(ctx, tx, org)
	return policy, hash, err
}

// LatestPolicyWithSeq is LatestPolicy and also returns the event seq of the
// verified policy.version row.
func LatestPolicyWithSeq(ctx context.Context, tx pgx.Tx, org string) (engine.Policy, string, int64, error) {
	q := queries.New(tx)
	policyRow, err := q.LatestEventByType(ctx, queries.LatestEventByTypeParams{
		OrgID: org,
		Type:  TypePolicyVersion,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return engine.Policy{}, "", 0, fmt.Errorf("policy.version for org %q: %w", org, ErrNotFound)
		}
		return engine.Policy{}, "", 0, fmt.Errorf("facts: load policy.version: %w", err)
	}
	if err := verifyRow(policyRow, org, TypePolicyVersion, "", WriterApp); err != nil {
		return engine.Policy{}, "", 0, fmt.Errorf("facts: policy.version seq %d: %w", policyRow.Seq, err)
	}
	var pv PolicyVersion
	if err := decodePayload(policyRow.Body, []string{"policy"}, &pv); err != nil {
		return engine.Policy{}, "", 0, fmt.Errorf("%w: facts: policy.version seq %d payload: %v", ErrInvalid, policyRow.Seq, err)
	}
	if got := engine.HashPolicy(pv.Policy); got == "" || got != policyRow.Subject {
		return engine.Policy{}, "", 0, fmt.Errorf("%w: facts: policy.version seq %d payload hash does not match subject", ErrInvalid, policyRow.Seq)
	}
	if policyRow.Seq < 1 {
		return engine.Policy{}, "", 0, fmt.Errorf("%w: facts: policy.version seq %d is invalid", ErrInvalid, policyRow.Seq)
	}
	return pv.Policy, policyRow.Subject, policyRow.Seq, nil
}

// LatestSnapshot loads and verifies the latest pr.snapshot for (repo, pr).
func LatestSnapshot(ctx context.Context, tx pgx.Tx, org, repo string, pr int64) (PRSnapshot, error) {
	snap, _, err := LatestSnapshotWithSeq(ctx, tx, org, repo, pr)
	return snap, err
}

// LatestSnapshotWithSeq is LatestSnapshot and also returns the event seq of
// the snapshot.
func LatestSnapshotWithSeq(ctx context.Context, tx pgx.Tx, org, repo string, pr int64) (PRSnapshot, int64, error) {
	snapSubject := fmt.Sprintf("%s#%d", repo, pr)
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePRSnapshot,
		Subject: snapSubject,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PRSnapshot{}, 0, fmt.Errorf("pr.snapshot %q: %w", snapSubject, ErrNotFound)
		}
		return PRSnapshot{}, 0, fmt.Errorf("facts: load pr.snapshot: %w", err)
	}
	snap, err := decodeSnapshotRow(row, org, repo, pr)
	if err != nil {
		return PRSnapshot{}, 0, err
	}
	return snap, row.Seq, nil
}

// SnapshotBefore loads and verifies the pr.snapshot that was the latest one
// for (repo, pr) when the event at seq was appended.
func SnapshotBefore(ctx context.Context, tx pgx.Tx, org, repo string, pr, seq int64) (PRSnapshot, error) {
	snap, _, err := snapshotBeforeWithSeq(ctx, tx, org, repo, pr, seq)
	return snap, err
}

func snapshotBeforeWithSeq(ctx context.Context, tx pgx.Tx, org, repo string, pr, seq int64) (PRSnapshot, int64, error) {
	snapSubject := fmt.Sprintf("%s#%d", repo, pr)
	row, err := queries.New(tx).LatestEventByTypeSubjectBefore(ctx, queries.LatestEventByTypeSubjectBeforeParams{
		OrgID:   org,
		Type:    TypePRSnapshot,
		Subject: snapSubject,
		Seq:     seq,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PRSnapshot{}, 0, fmt.Errorf("pr.snapshot %q before seq %d: %w", snapSubject, seq, ErrNotFound)
		}
		return PRSnapshot{}, 0, fmt.Errorf("facts: load pr.snapshot before seq %d: %w", seq, err)
	}
	snap, err := decodeSnapshotRow(row, org, repo, pr)
	return snap, row.Seq, err
}

// SnapshotAtSeq loads and verifies the exact pr.snapshot event at seq for
// (repo, pr). Any hash, writer, copied-column or payload mismatch is an error.
func SnapshotAtSeq(ctx context.Context, tx pgx.Tx, org, repo string, pr, seq int64) (PRSnapshot, error) {
	snapSubject := fmt.Sprintf("%s#%d", repo, pr)
	row, err := queries.New(tx).GetEvent(ctx, queries.GetEventParams{OrgID: org, Seq: seq})
	if err != nil {
		return PRSnapshot{}, fmt.Errorf("facts: load pr.snapshot seq %d: %w", seq, err)
	}
	if row.Type != TypePRSnapshot || row.Subject != snapSubject {
		return PRSnapshot{}, fmt.Errorf("facts: pr.snapshot seq %d is not a snapshot for %s", seq, snapSubject)
	}
	return decodeSnapshotRow(row, org, repo, pr)
}

func decodeSnapshotRow(row queries.Event, org, repo string, pr int64) (PRSnapshot, error) {
	snapSubject := fmt.Sprintf("%s#%d", repo, pr)
	if err := verifyRow(row, org, TypePRSnapshot, snapSubject, WriterApp); err != nil {
		return PRSnapshot{}, fmt.Errorf("facts: pr.snapshot seq %d: %w", row.Seq, err)
	}
	var snap PRSnapshot
	required := []string{"repo", "pr", "head", "base", "entries", "links", "complete", "initiators", "initiators_complete"}
	optional := []string{"base_ref"}
	err := decodePayloadWithOptional(row.Body, required, optional, &snap, func(obj map[string]any) error {
		// encoding/json decodes null into false for a bool, so require an
		// actual JSON boolean for both completeness flags.
		for _, field := range []string{"complete", "initiators_complete"} {
			v, ok := obj[field]
			if !ok {
				return fmt.Errorf("payload missing field %q", field)
			}
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("payload field %q must be a JSON boolean", field)
			}
		}
		if v, ok := obj["base_ref"]; ok {
			s, ok := v.(string)
			if !ok || !checkname.ValidBaseRef(s) {
				return fmt.Errorf("payload field %q must be a valid base_ref string", "base_ref")
			}
		}
		return nil
	})
	if err != nil {
		return PRSnapshot{}, fmt.Errorf("%w: facts: pr.snapshot seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if snap.Repo != repo || snap.PR != pr {
		return PRSnapshot{}, fmt.Errorf("%w: facts: pr.snapshot seq %d repo/pr does not match subject", ErrInvalid, row.Seq)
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
	in, err := DecodePRInput(row.Body)
	if err != nil {
		return PRInput{}, fmt.Errorf("%w: facts: pr.input seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if in.Repo != repo || in.PR != pr {
		return PRInput{}, fmt.Errorf("%w: facts: pr.input seq %d repo/pr does not match subject", ErrInvalid, row.Seq)
	}
	return in, nil
}

// DecodePRInput strictly decodes and validates a pr.input payload. base_ref is
// optional on legacy pre-#187 rows and must be a valid base ref when present.
func DecodePRInput(body []byte) (PRInput, error) {
	var in PRInput
	requiredInput := []string{"repo", "pr", "head", "base", "input_hash", "complete", "readable", "reasons"}
	optionalInput := []string{"base_ref"}
	if err := decodePayloadWithOptional(body, requiredInput, optionalInput, &in, func(obj map[string]any) error {
		if v, ok := obj["base_ref"]; ok {
			s, ok := v.(string)
			if !ok || !checkname.ValidBaseRef(s) {
				return fmt.Errorf("payload field %q must be a valid base_ref string", "base_ref")
			}
		}
		return nil
	}); err != nil {
		return PRInput{}, err
	}
	if err := ValidatePRInput(in); err != nil {
		return PRInput{}, err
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
	if in.BaseRef != "" && !checkname.ValidBaseRef(in.BaseRef) {
		return errors.New("base_ref is malformed")
	}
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
	if snap.Head != req.Head || snap.Base != req.Base || snap.BaseRef != req.BaseRef {
		return Input{}, ErrStale
	}

	verdicts, err := VerdictsForDecision(ctx, tx, org, req.DecisionID)
	if err != nil {
		return Input{}, err
	}
	releases, err := ReleaseRecordsForDecision(ctx, tx, org, req.DecisionID)
	if err != nil {
		return Input{}, err
	}

	return Input{
		Policy:     pv,
		PolicyHash: policyHash,
		Snapshot:   snap,
		Verdicts:   verdicts,
		Releases:   releases,
	}, nil
}

// VerdictsForDecision loads and verifies every verdict.recorded event for
// decisionID in log order.
func VerdictsForDecision(ctx context.Context, tx pgx.Tx, org, decisionID string) ([]engine.Verdict, error) {
	return VerdictsForDecisionBefore(ctx, tx, org, decisionID, math.MaxInt64)
}

// VerdictsForDecisionBefore verifies every verdict.recorded event for
// decisionID and returns those appended before seq, in log order.
func VerdictsForDecisionBefore(ctx context.Context, tx pgx.Tx, org, decisionID string, seq int64) ([]engine.Verdict, error) {
	verdictRows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeVerdictRecorded,
		Subject: decisionID,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load verdict.recorded: %w", err)
	}
	verdicts := make([]engine.Verdict, 0, len(verdictRows))
	for _, row := range verdictRows {
		if err := verifyRowAny(row, org, TypeVerdictRecorded, decisionID, WriterApp, WriterWorker); err != nil {
			return nil, fmt.Errorf("facts: verdict.recorded seq %d: %w", row.Seq, err)
		}
		var v engine.Verdict
		if err := decodePayload(row.Body, []string{"check", "decision", "kind", "at", "run"}, &v); err != nil {
			return nil, fmt.Errorf("%w: facts: verdict.recorded seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if row.Seq < seq {
			verdicts = append(verdicts, v)
		}
	}
	return verdicts, nil
}

// ReleaseRecordsForDecision loads and verifies every release.recorded event
// for decisionID in log order, attaching each row's seq and at metadata.
func ReleaseRecordsForDecision(ctx context.Context, tx pgx.Tx, org, decisionID string) ([]ReleaseRecord, error) {
	releaseRows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeReleaseRecorded,
		Subject: decisionID,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load release.recorded: %w", err)
	}
	releases := make([]ReleaseRecord, 0, len(releaseRows))
	for _, row := range releaseRows {
		if err := verifyRow(row, org, TypeReleaseRecorded, decisionID, WriterApp); err != nil {
			return nil, fmt.Errorf("facts: release.recorded seq %d: %w", row.Seq, err)
		}
		var rec ReleaseRecord
		if err := decodePayload(row.Body, []string{"action", "assertions"}, &rec); err != nil {
			return nil, fmt.Errorf("%w: facts: release.recorded seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		rec.Seq = row.Seq
		rec.At = row.At.UTC()
		releases = append(releases, rec)
	}
	return releases, nil
}

func verifyRow(row queries.Event, wantOrg, wantType, wantSubject, wantWriter string) error {
	return verifyRowAny(row, wantOrg, wantType, wantSubject, wantWriter)
}

// verifyRowAny is verifyRow with one or more allowed writers.
func verifyRowAny(row queries.Event, wantOrg, wantType, wantSubject string, wantWriters ...string) error {
	if len(row.PrevHash) != 32 || len(row.Hash) != 32 {
		return fmt.Errorf("%w: hash lengths are not 32 bytes", ErrInvalid)
	}
	var prev [32]byte
	copy(prev[:], row.PrevHash)
	got := events.Hash(prev, row.Body)
	if !bytes.Equal(got[:], row.Hash) {
		return fmt.Errorf("%w: row hash does not match prev_hash and body", ErrInvalid)
	}
	env, err := events.Decode(row.Body)
	if err != nil {
		return fmt.Errorf("%w: decode body: %v", ErrInvalid, err)
	}
	if row.OrgID != env.Org || row.OrgID != wantOrg ||
		row.Seq != env.Seq ||
		row.Type != env.Type || row.Type != wantType ||
		row.Actor != env.Actor ||
		row.Subject != env.Subject || (wantSubject != "" && row.Subject != wantSubject) ||
		row.Writer != env.Writer {
		return fmt.Errorf("%w: copied columns do not match body", ErrInvalid)
	}
	at, err := time.Parse(events.AtLayout, env.At)
	if err != nil || !row.At.Equal(at) {
		return fmt.Errorf("%w: at column does not match body", ErrInvalid)
	}
	for _, wantWriter := range wantWriters {
		if env.Writer == wantWriter {
			return nil
		}
	}
	if len(wantWriters) == 1 {
		return fmt.Errorf("%w: unexpected writer %q, want %q", ErrInvalid, env.Writer, wantWriters[0])
	}
	return fmt.Errorf("%w: unexpected writer %q, want one of %q", ErrInvalid, env.Writer, wantWriters)
}

// LatestSnapshotFoldWithSeq is LatestSnapshotWithSeq matching the repository
// name case-insensitively, for read endpoints that bound owner but match repo
// case-insensitively. The returned snapshot carries the stored repository name.
func LatestSnapshotFoldWithSeq(ctx context.Context, tx pgx.Tx, org, repo string, pr int64) (PRSnapshot, int64, error) {
	subject := fmt.Sprintf("%s#%d", repo, pr)
	row, err := queries.New(tx).LatestEventByTypeSubjectFold(ctx, queries.LatestEventByTypeSubjectFoldParams{
		OrgID: org,
		Type:  TypePRSnapshot,
		Lower: subject,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PRSnapshot{}, 0, fmt.Errorf("pr.snapshot %q: %w", subject, ErrNotFound)
		}
		return PRSnapshot{}, 0, fmt.Errorf("facts: load pr.snapshot: %w", err)
	}
	// The stored repo name is in the payload; decode against it after checking
	// the hash and envelope. decodeSnapshotRow checks repo/pr against subject,
	// so pass the stored repo from the payload's subject prefix.
	storedRepo, ok := snapshotSubjectRepo(row.Subject, pr)
	if !ok {
		return PRSnapshot{}, 0, fmt.Errorf("%w: pr.snapshot subject %q is malformed", ErrInvalid, row.Subject)
	}
	snap, err := decodeSnapshotRow(row, org, storedRepo, pr)
	if err != nil {
		return PRSnapshot{}, 0, err
	}
	return snap, row.Seq, nil
}

func snapshotSubjectRepo(subject string, pr int64) (string, bool) {
	wantSuffix := fmt.Sprintf("#%d", pr)
	if len(subject) <= len(wantSuffix) || subject[len(subject)-len(wantSuffix):] != wantSuffix {
		return "", false
	}
	return subject[:len(subject)-len(wantSuffix)], true
}

// LoadDecisionRecorded loads and verifies the decision.recorded event at seq
// for wantDecisionID. Any hash, writer, copied-column or strict payload
// mismatch returns an error wrapping ErrInvalid.
func LoadDecisionRecorded(ctx context.Context, tx pgx.Tx, org, wantDecisionID string, seq int64) (DecisionRecorded, error) {
	row, err := queries.New(tx).GetEvent(ctx, queries.GetEventParams{OrgID: org, Seq: seq})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DecisionRecorded{}, fmt.Errorf("%w: decision.recorded seq %d not found", ErrInvalid, seq)
		}
		return DecisionRecorded{}, fmt.Errorf("facts: load decision.recorded seq %d: %w", seq, err)
	}
	if row.Type != TypeDecisionRecorded || row.Subject != wantDecisionID {
		return DecisionRecorded{}, fmt.Errorf("%w: seq %d is not a decision.recorded for %s", ErrInvalid, seq, wantDecisionID)
	}
	if err := verifyRow(row, org, TypeDecisionRecorded, wantDecisionID, WriterApp); err != nil {
		return DecisionRecorded{}, fmt.Errorf("facts: decision.recorded seq %d: %w", seq, err)
	}
	d, err := DecodeDecisionRecorded(row.Body)
	if err != nil {
		return DecisionRecorded{}, fmt.Errorf("%w: facts: decision.recorded seq %d payload: %v", ErrInvalid, seq, err)
	}
	if d.DecisionID != wantDecisionID {
		return DecisionRecorded{}, fmt.Errorf("%w: facts: decision.recorded seq %d decision id does not match subject", ErrInvalid, seq)
	}
	return d, nil
}

// LatestSettled loads and verifies the latest signer.settled event for
// decisionID and returns the fact with its event seq. It fails closed on any
// hash, writer, copied-column or strict payload mismatch.
func LatestSettled(ctx context.Context, tx pgx.Tx, org, decisionID string) (SettledFact, int64, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeSignerSettled,
		Subject: decisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettledFact{}, 0, fmt.Errorf("signer.settled for %q: %w", decisionID, ErrNotFound)
		}
		return SettledFact{}, 0, fmt.Errorf("facts: load signer.settled: %w", err)
	}
	if err := verifyRow(row, org, TypeSignerSettled, decisionID, WriterSigner); err != nil {
		return SettledFact{}, 0, fmt.Errorf("facts: signer.settled seq %d: %w", row.Seq, err)
	}
	var s SettledFact
	if err := decodePayload(row.Body, []string{"decision_id", "key", "class", "outcome", "passes", "conclusion", "check_run_id", "reasons"}, &s); err != nil {
		return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if s.DecisionID != decisionID {
		return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d decision id does not match subject", ErrInvalid, row.Seq)
	}
	if s.Key.Org != org || s.Key.Repo == "" ||
		!(validLowerHex(s.Key.Head, 40) || validLowerHex(s.Key.Head, 64)) ||
		!(validLowerHex(s.Key.Base, 40) || validLowerHex(s.Key.Base, 64)) ||
		(s.Key.BaseRef != "" && !checkname.ValidBaseRef(s.Key.BaseRef)) ||
		!validLowerHex(s.Key.PolicyHash, 64) || engine.DecisionID(s.Key) != decisionID {
		return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d key is malformed", ErrInvalid, row.Seq)
	}
	if s.Conclusion != "success" && s.Conclusion != "failure" {
		return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d conclusion is invalid", ErrInvalid, row.Seq)
	}
	if s.Class != "" && !validClass(s.Class) {
		return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d class is invalid", ErrInvalid, row.Seq)
	}
	if _, ok := outcomeName(s.Outcome); !ok {
		return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d outcome is invalid", ErrInvalid, row.Seq)
	}
	for _, r := range s.Reasons {
		if r.Code == "" || len(r.Code) > 128 || len(r.Subject) > 128 || len(r.Run) > 128 {
			return SettledFact{}, 0, fmt.Errorf("%w: facts: signer.settled seq %d reason is malformed", ErrInvalid, row.Seq)
		}
	}
	return s, row.Seq, nil
}

// DecodePayload strictly decodes an event payload with exactly the required
// fields into out, rejecting unknown fields and trailing data.
func DecodePayload(body []byte, required []string, out any) error {
	return decodePayload(body, required, out)
}

func decodePayload(body []byte, required []string, out any) error {
	return decodePayloadChecked(body, required, out, nil)
}

func decodePayloadWithOptional(body []byte, required, optional []string, out any, check func(map[string]any) error) error {
	return decodePayloadFields(body, required, optional, out, check)
}

func decodePayloadFields(body []byte, required, optional []string, out any, check func(map[string]any) error) error {
	env, err := events.Decode(body)
	if err != nil {
		return err
	}
	obj, ok := env.Payload.(map[string]any)
	if !ok {
		return errors.New("payload is not an object")
	}
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, key := range required {
		allowed[key] = true
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("payload missing field %q", key)
		}
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key := range obj {
		if !allowed[key] {
			return fmt.Errorf("payload has unexpected field %q", key)
		}
	}
	if check != nil {
		if err := check(obj); err != nil {
			return err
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

func decodePayloadChecked(body []byte, required []string, out any, check func(map[string]any) error) error {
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
	if check != nil {
		if err := check(obj); err != nil {
			return err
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

func validLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validClass(c engine.ChangeClass) bool {
	return c == engine.ClassOrdinary || c == engine.ClassSensitive || c == engine.ClassPrivileged
}

// DecodeDecisionOpened strictly decodes and validates a decision.opened
// payload.
func DecodeDecisionOpened(body []byte) (DecisionOpened, error) {
	var d DecisionOpened
	if err := decodePayload(body, []string{"decision_id", "key", "pr", "class", "snapshot_seq", "input_hash", "checks"}, &d); err != nil {
		return DecisionOpened{}, err
	}
	if err := validateDecisionOpened(d); err != nil {
		return DecisionOpened{}, err
	}
	return d, nil
}

func validateDecisionOpened(d DecisionOpened) error {
	if !validLowerHex(d.DecisionID, 64) {
		return errors.New("decision_id must be 64 lowercase hex characters")
	}
	if d.Key.Org == "" || d.Key.Repo == "" || len(d.Key.Org) > 255 || len(d.Key.Repo) > 255 ||
		!(validLowerHex(d.Key.Head, 40) || validLowerHex(d.Key.Head, 64)) ||
		!(validLowerHex(d.Key.Base, 40) || validLowerHex(d.Key.Base, 64)) ||
		(d.Key.BaseRef != "" && !checkname.ValidBaseRef(d.Key.BaseRef)) ||
		!validLowerHex(d.Key.PolicyHash, 64) {
		return errors.New("decision key is malformed")
	}
	if got := engine.DecisionID(d.Key); got == "" || got != d.DecisionID {
		return errors.New("decision_id does not match the decision key")
	}
	if d.PR < 0 || d.PR > 1<<53 {
		return errors.New("pr is out of range")
	}
	if !validClass(d.Class) {
		return errors.New("change class is invalid")
	}
	if d.SnapshotSeq < 1 || d.SnapshotSeq > 1<<53 {
		return errors.New("snapshot_seq is out of range")
	}
	if !validLowerHex(d.InputHash, 64) {
		return errors.New("input_hash must be 64 lowercase hex characters")
	}
	if d.Checks == nil || len(d.Checks) == 0 {
		return errors.New("checks must be a non-empty array")
	}
	seen := make(map[string]bool, len(d.Checks))
	for _, c := range d.Checks {
		if c == "" || len(c) > 128 {
			return errors.New("check id is malformed")
		}
		if seen[c] {
			return errors.New("duplicate check id")
		}
		seen[c] = true
	}
	return nil
}

// DecisionOpenedAt loads and verifies the exact decision.opened event at seq
// for wantDecisionID.
func DecisionOpenedAt(ctx context.Context, tx pgx.Tx, org string, seq int64, wantDecisionID string) (DecisionOpened, error) {
	row, err := queries.New(tx).GetEvent(ctx, queries.GetEventParams{OrgID: org, Seq: seq})
	if err != nil {
		return DecisionOpened{}, fmt.Errorf("facts: load decision.opened seq %d: %w", seq, err)
	}
	if row.Type != TypeDecisionOpened || row.Subject != wantDecisionID {
		return DecisionOpened{}, fmt.Errorf("facts: decision.opened seq %d is not for decision %s", seq, wantDecisionID)
	}
	if err := verifyRow(row, org, TypeDecisionOpened, wantDecisionID, WriterApp); err != nil {
		return DecisionOpened{}, fmt.Errorf("facts: decision.opened seq %d: %w", seq, err)
	}
	d, err := DecodeDecisionOpened(row.Body)
	if err != nil {
		return DecisionOpened{}, fmt.Errorf("facts: decision.opened seq %d payload: %w", seq, err)
	}
	if d.DecisionID != wantDecisionID {
		return DecisionOpened{}, fmt.Errorf("facts: decision.opened seq %d decision id does not match subject", seq)
	}
	return d, nil
}

// DecodeRunRecorded strictly decodes and validates a run.recorded payload.
func DecodeRunRecorded(body []byte) (RunRecorded, error) {
	var r RunRecorded
	if err := decodePayload(body, []string{"run", "decision", "check", "input_hash", "attempts", "outcome", "error", "provider", "model", "output", "cost_micros", "tokens_in", "tokens_out", "latency_ms"}, &r); err != nil {
		return RunRecorded{}, err
	}
	if err := validateRunRecorded(r); err != nil {
		return RunRecorded{}, err
	}
	return r, nil
}

func validateRunRecorded(r RunRecorded) error {
	if !validLowerHex(r.Run, 64) || !validLowerHex(r.Decision, 64) || !validLowerHex(r.InputHash, 64) {
		return errors.New("run, decision or input_hash is malformed")
	}
	if r.Check == "" || len(r.Check) > 128 {
		return errors.New("check id is malformed")
	}
	if got := RunID(r.Decision, r.Check, r.InputHash); got == "" || got != r.Run {
		return errors.New("run id does not match the decision, check and input hash")
	}
	if r.Attempts < 1 || r.Attempts > 1000 {
		return errors.New("attempts is out of range")
	}
	if _, ok := verdictKindName(r.Outcome); !ok {
		return errors.New("outcome is invalid")
	}
	if !utf8Valid(r.Error) || !utf8Valid(r.Provider) || !utf8Valid(r.Model) {
		return errors.New("text field is not valid UTF-8")
	}
	if len(r.Error) > 128 || len(r.Provider) > 128 || len(r.Model) > 128 {
		return errors.New("text field is too long")
	}
	if !validLowerHex(r.Output, 64) {
		return errors.New("output digest must be 64 lowercase hex characters")
	}
	if r.CostMicros < 0 || r.CostMicros > 1<<53 || r.TokensIn < 0 || r.TokensIn > 1<<53 ||
		r.TokensOut < 0 || r.TokensOut > 1<<53 || r.LatencyMS < 0 || r.LatencyMS > 1<<53 {
		return errors.New("numeric run field is out of range")
	}
	return nil
}

// DecodeDecisionRecorded strictly decodes and validates a decision.recorded
// payload.
func DecodeDecisionRecorded(body []byte) (DecisionRecorded, error) {
	var d DecisionRecorded
	required := []string{"decision_id", "class", "outcome", "valid", "complete", "passes", "reasons"}
	if err := decodePayloadWithOptional(body, required, []string{"deny"}, &d, func(obj map[string]any) error {
		if v, ok := obj["deny"]; ok && v != DecisionDenyStops && v != DecisionDenyOverruled {
			return errors.New("deny must be stops or overruled when present")
		}
		return nil
	}); err != nil {
		return DecisionRecorded{}, err
	}
	if err := validateDecisionRecorded(d); err != nil {
		return DecisionRecorded{}, err
	}
	return d, nil
}

func validateDecisionRecorded(d DecisionRecorded) error {
	if !validLowerHex(d.DecisionID, 64) {
		return errors.New("decision_id must be 64 lowercase hex characters")
	}
	if !validClass(d.Class) {
		return errors.New("change class is invalid")
	}
	if _, ok := outcomeName(d.Outcome); !ok {
		return errors.New("outcome is invalid")
	}
	if d.Reasons == nil {
		return errors.New("reasons must be an array")
	}
	for _, r := range d.Reasons {
		if r.Code == "" || len(r.Code) > 128 || len(r.Subject) > 128 || len(r.Run) > 128 {
			return errors.New("reason is malformed")
		}
	}
	if d.Passes && (!d.Valid || !d.Complete) {
		return errors.New("passes requires a valid, complete approved or released held/pending decision")
	}
	if (d.Deny == DecisionDenyStops && d.Passes) || (d.Deny == DecisionDenyOverruled && !d.Passes) {
		return errors.New("deny does not match passes")
	}
	return nil
}

func verdictKindName(k engine.VerdictKind) (string, bool) {
	switch k {
	case engine.VerdictError:
		return "error", true
	case engine.VerdictPass:
		return "pass", true
	case engine.VerdictDeny:
		return "deny", true
	case engine.VerdictGrey:
		return "grey", true
	default:
		return "", false
	}
}

func outcomeName(o engine.Outcome) (string, bool) {
	switch o {
	case engine.OutcomeHeld:
		return "held", true
	case engine.OutcomePending:
		return "pending", true
	case engine.OutcomeApproved:
		return "approved", true
	default:
		return "", false
	}
}

func utf8Valid(s string) bool {
	return utf8.ValidString(s)
}

// DecodeVerdictRecorded strictly decodes a verdict.recorded payload.
func DecodeVerdictRecorded(body []byte) (engine.Verdict, error) {
	var v engine.Verdict
	if err := decodePayload(body, []string{"check", "decision", "kind", "at", "run"}, &v); err != nil {
		return engine.Verdict{}, err
	}
	if v.Check == "" || len(v.Check) > 128 || !validLowerHex(v.Decision, 64) ||
		v.Run == "" || len(v.Run) > 128 || v.At < 0 || v.At > 1<<53 {
		return engine.Verdict{}, errors.New("verdict is malformed")
	}
	if _, ok := verdictKindName(v.Kind); !ok {
		return engine.Verdict{}, errors.New("verdict kind is invalid")
	}
	return v, nil
}
