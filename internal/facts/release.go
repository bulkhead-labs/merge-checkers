package facts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// ValidateReleaseRequestID checks rrq_ followed by 32 lowercase hex characters.
func ValidateReleaseRequestID(id string) error {
	if len(id) != len("rrq_")+32 || id[:4] != "rrq_" || !validLowerHex(id[4:], 32) {
		return errors.New("release_request_id must be rrq_ followed by 32 lowercase hex characters")
	}
	return nil
}

// ValidateReleaseAction checks that a is a well-formed release action bound to
// its own decision key and that its digest can be computed.
func ValidateReleaseAction(a engine.ReleaseAction) error {
	if a.Action != "release" {
		return errors.New("action must be release")
	}
	if a.Org == "" || len(a.Org) > 255 || !utf8Valid(a.Org) ||
		a.Repo == "" || len(a.Repo) > 255 || !utf8Valid(a.Repo) {
		return errors.New("org or repo is malformed")
	}
	if a.PR < 1 || a.PR > MaxSafeInteger {
		return errors.New("pr is out of range")
	}
	if !(validLowerHex(a.Head, 40) || validLowerHex(a.Head, 64)) ||
		!(validLowerHex(a.Base, 40) || validLowerHex(a.Base, 64)) {
		return errors.New("head or base is malformed")
	}
	if a.BaseRef != "" && !checkname.ValidBaseRef(a.BaseRef) {
		return errors.New("base_ref is malformed")
	}
	if !validLowerHex(a.Decision, 64) || !validLowerHex(a.PolicyHash, 64) {
		return errors.New("decision or policy_hash is malformed")
	}
	k := engine.Key{Org: a.Org, Repo: a.Repo, Head: a.Head, Base: a.Base, BaseRef: a.BaseRef, PolicyHash: a.PolicyHash}
	if got := engine.DecisionID(k); got == "" || got != a.Decision {
		return errors.New("decision does not match the action key")
	}
	if _, err := DecodeCanonicalBase64URL(a.Nonce, 32, 32); err != nil {
		return fmt.Errorf("nonce %v", err)
	}
	if a.Expires < 1 || a.Expires > MaxSafeInteger {
		return errors.New("expires is out of range")
	}
	if _, ok := engine.ParseOverrules(a.Overrules); !ok {
		return errors.New("overrules must be sorted, unique deny ids joined by commas")
	}
	if _, err := a.Digest(); err != nil {
		return fmt.Errorf("action digest cannot be computed: %v", err)
	}
	return nil
}

// ValidateReleaseRequested validates a release.requested payload against the
// event org and time: the action matches its key and org, the nonce is 32
// random bytes in canonical unpadded base64url and expires is strictly after
// the event time.
func ValidateReleaseRequested(p ReleaseRequested, org string, at time.Time) error {
	if err := ValidateReleaseRequestID(p.ReleaseRequestID); err != nil {
		return err
	}
	if err := ValidateReleaseAction(p.Action); err != nil {
		return err
	}
	if p.Action.Org != org {
		return errors.New("action org does not match the event org")
	}
	if p.Action.Expires <= at.Unix() {
		return errors.New("action expires must be after the event time")
	}
	return nil
}

// DecodeReleaseRequested strictly decodes and validates the static fields of a
// release.requested payload (everything except the event-relative org and
// expiry checks).
func DecodeReleaseRequested(body []byte) (ReleaseRequested, error) {
	var p ReleaseRequested
	err := decodePayloadChecked(body, []string{"release_request_id", "action"}, &p, func(obj map[string]any) error {
		if err := requireFieldTypes(obj, fieldType{"release_request_id", "string"}); err != nil {
			return err
		}
		if _, ok := obj["action"].(map[string]any); !ok {
			return errors.New("payload field \"action\" must be a JSON object")
		}
		return nil
	})
	if err != nil {
		return ReleaseRequested{}, err
	}
	if err := ValidateReleaseRequestID(p.ReleaseRequestID); err != nil {
		return ReleaseRequested{}, err
	}
	if err := ValidateReleaseAction(p.Action); err != nil {
		return ReleaseRequested{}, err
	}
	return p, nil
}

// LoadReleaseRequested loads and verifies the release.requested event at seq
// for requestID. It returns the payload and the event time. Any hash, writer,
// copied-column, strict payload, org or expiry mismatch fails closed.
func LoadReleaseRequested(ctx context.Context, tx pgx.Tx, org, requestID string, seq int64) (ReleaseRequested, time.Time, error) {
	row, err := queries.New(tx).GetEvent(ctx, queries.GetEventParams{OrgID: org, Seq: seq})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ReleaseRequested{}, time.Time{}, fmt.Errorf("%w: release.requested seq %d not found", ErrInvalid, seq)
		}
		return ReleaseRequested{}, time.Time{}, fmt.Errorf("facts: load release.requested seq %d: %w", seq, err)
	}
	if row.Type != TypeReleaseRequested || row.Subject != requestID {
		return ReleaseRequested{}, time.Time{}, fmt.Errorf("%w: seq %d is not a release.requested for %s", ErrInvalid, seq, requestID)
	}
	if err := verifyRow(row, org, TypeReleaseRequested, requestID, WriterApp); err != nil {
		return ReleaseRequested{}, time.Time{}, fmt.Errorf("facts: release.requested seq %d: %w", seq, err)
	}
	p, err := DecodeReleaseRequested(row.Body)
	if err != nil {
		return ReleaseRequested{}, time.Time{}, fmt.Errorf("%w: facts: release.requested seq %d payload: %v", ErrInvalid, seq, err)
	}
	if p.ReleaseRequestID != requestID {
		return ReleaseRequested{}, time.Time{}, fmt.Errorf("%w: facts: release.requested seq %d release_request_id does not match subject", ErrInvalid, seq)
	}
	if err := ValidateReleaseRequested(p, org, row.At.UTC()); err != nil {
		return ReleaseRequested{}, time.Time{}, fmt.Errorf("%w: facts: release.requested seq %d payload: %v", ErrInvalid, seq, err)
	}
	return p, row.At.UTC(), nil
}

// DecodeReleaseRecorded strictly decodes and validates a release.recorded
// payload action and each assertion's wire shape.
func DecodeReleaseRecorded(body []byte) (ReleaseRecorded, error) {
	var rec ReleaseRecorded
	err := decodePayloadChecked(body, []string{"action", "assertions"}, &rec, func(obj map[string]any) error {
		if _, ok := obj["action"].(map[string]any); !ok {
			return errors.New("payload field \"action\" must be a JSON object")
		}
		if _, ok := obj["assertions"].([]any); !ok {
			return errors.New("payload field \"assertions\" must be a JSON array")
		}
		return nil
	})
	if err != nil {
		return ReleaseRecorded{}, err
	}
	if err := ValidateReleaseAction(rec.Action); err != nil {
		return ReleaseRecorded{}, err
	}
	for i, raw := range rec.Assertions {
		if _, err := DecodeReleaseAssertion(raw); err != nil {
			return ReleaseRecorded{}, fmt.Errorf("assertions[%d]: %v", i, err)
		}
	}
	return rec, nil
}

// PolicyByHash loads and verifies the policy.version event with subject
// policyHash. It returns ErrNotFound when no such policy event exists.
func PolicyByHash(ctx context.Context, tx pgx.Tx, org, policyHash string) (engine.Policy, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePolicyVersion,
		Subject: policyHash,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return engine.Policy{}, fmt.Errorf("policy.version %q: %w", policyHash, ErrNotFound)
		}
		return engine.Policy{}, fmt.Errorf("facts: load policy.version by hash: %w", err)
	}
	if err := verifyRow(row, org, TypePolicyVersion, policyHash, WriterApp); err != nil {
		return engine.Policy{}, fmt.Errorf("facts: policy.version seq %d: %w", row.Seq, err)
	}
	var pv PolicyVersion
	if err := decodePayload(row.Body, []string{"policy"}, &pv); err != nil {
		return engine.Policy{}, fmt.Errorf("%w: facts: policy.version seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if got := engine.HashPolicy(pv.Policy); got == "" || got != policyHash {
		return engine.Policy{}, fmt.Errorf("%w: facts: policy.version seq %d payload hash does not match subject", ErrInvalid, row.Seq)
	}
	return pv.Policy, nil
}
