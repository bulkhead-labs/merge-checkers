package facts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

const (
	// MaxDenyReasonRunes is the longest deny reason in characters.
	MaxDenyReasonRunes = 500
	// DenyTTLSeconds is how long a deny action may be signed after it was made.
	DenyTTLSeconds int64 = 5 * 60
)

// DenyRecorded is the payload of a deny.recorded event. Subject is
// "<repo>#<pr>". Assertions holds exactly one assertion.
type DenyRecorded struct {
	Action     engine.DenyAction `json:"action"`
	Assertions []json.RawMessage `json:"assertions"`
}

// DenyRecord is one deny.recorded row whose hash, writer, columns and payload
// were checked. ID is the deny id. Its signature is not verified here: only
// internal/release turns a DenyRecord into an engine.Deny.
type DenyRecord struct {
	ID        string
	Action    engine.DenyAction
	Assertion ReleaseAssertion
	Seq       int64
	At        time.Time
}

// ValidateDenyReason checks the reason text: 1 to 500 characters of valid
// UTF-8, not only spaces, with no control, bidirectional or invisible
// characters. The text stays untrusted after this check.
func ValidateDenyReason(reason string) error {
	if !utf8.ValidString(reason) {
		return errors.New("reason is not valid UTF-8")
	}
	if n := utf8.RuneCountInString(reason); n < 1 || n > MaxDenyReasonRunes {
		return fmt.Errorf("reason must be 1..%d characters", MaxDenyReasonRunes)
	}
	if strings.TrimSpace(reason) == "" {
		return errors.New("reason is only spaces")
	}
	for _, r := range reason {
		// IsPrint refuses control, format (bidirectional, zero-width), private
		// use and every space but U+0020. The rest render as nothing.
		if !unicode.IsPrint(r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
			unicode.Is(unicode.Variation_Selector, r) || r == '\u2800' {
			return errors.New("reason contains a control or invisible character")
		}
	}
	return nil
}

// ValidateDenyAction checks that a is a well-formed deny action bound to its
// own decision key and that its digest can be computed.
func ValidateDenyAction(a engine.DenyAction) error {
	if a.Action != engine.ActionDeny {
		return errors.New("action must be deny")
	}
	if a.Org == "" || len(a.Org) > 255 || !utf8Valid(a.Org) ||
		a.Repo == "" || len(a.Repo) > 255 || !utf8Valid(a.Repo) {
		return errors.New("org or repo is malformed")
	}
	if a.PR < 1 || a.PR > MaxSafeInteger {
		return errors.New("pr is out of range")
	}
	if !validSHA(a.Head) || !validSHA(a.Base) {
		return errors.New("head or base is malformed")
	}
	if !checkname.ValidBaseRef(a.BaseRef) {
		return errors.New("base_ref is malformed")
	}
	if !validLowerHex(a.PolicyHash, 64) {
		return errors.New("policy_hash is malformed")
	}
	k := engine.Key{Org: a.Org, Repo: a.Repo, Head: a.Head, Base: a.Base, BaseRef: a.BaseRef, PolicyHash: a.PolicyHash}
	if got := engine.DecisionID(k); got == "" || got != a.Decision {
		return errors.New("decision does not match the action key")
	}
	if err := ValidateDenyReason(a.Reason); err != nil {
		return err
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

func validSHA(s string) bool { return validLowerHex(s, 40) || validLowerHex(s, 64) }

// DecodeDenyRecorded strictly decodes and validates a deny.recorded payload:
// a valid action and exactly one well-formed assertion.
func DecodeDenyRecorded(body []byte) (DenyRecorded, error) {
	var rec DenyRecorded
	err := decodePayloadChecked(body, []string{"action", "assertions"}, &rec, func(obj map[string]any) error {
		if _, ok := obj["action"].(map[string]any); !ok {
			return errors.New("payload field \"action\" must be a JSON object")
		}
		if list, ok := obj["assertions"].([]any); !ok || len(list) != 1 {
			return errors.New("payload field \"assertions\" must be a JSON array with one assertion")
		}
		return nil
	})
	if err != nil {
		return DenyRecorded{}, err
	}
	if err := ValidateDenyAction(rec.Action); err != nil {
		return DenyRecorded{}, err
	}
	if _, err := DecodeReleaseAssertion(rec.Assertions[0]); err != nil {
		return DenyRecorded{}, fmt.Errorf("assertions[0]: %v", err)
	}
	return rec, nil
}

// DenySubject returns the subject of a deny.recorded or pr.snapshot event.
func DenySubject(repo string, pr int64) string { return fmt.Sprintf("%s#%d", repo, pr) }

func decodeDenyRow(row queries.Event, org string) (DenyRecord, error) {
	if err := verifyRow(row, org, TypeDenyRecorded, "", WriterApp); err != nil {
		return DenyRecord{}, fmt.Errorf("facts: deny.recorded seq %d: %w", row.Seq, err)
	}
	rec, err := DecodeDenyRecorded(row.Body)
	if err != nil {
		return DenyRecord{}, fmt.Errorf("%w: facts: deny.recorded seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if rec.Action.Org != org || row.Subject != DenySubject(rec.Action.Repo, rec.Action.PR) {
		return DenyRecord{}, fmt.Errorf("%w: facts: deny.recorded seq %d action does not match the event", ErrInvalid, row.Seq)
	}
	id, err := rec.Action.ID()
	if err != nil {
		return DenyRecord{}, fmt.Errorf("%w: facts: deny.recorded seq %d id: %v", ErrInvalid, row.Seq, err)
	}
	assertion, err := DecodeReleaseAssertion(rec.Assertions[0])
	if err != nil {
		return DenyRecord{}, fmt.Errorf("%w: facts: deny.recorded seq %d assertion: %v", ErrInvalid, row.Seq, err)
	}
	return DenyRecord{ID: id, Action: rec.Action, Assertion: assertion, Seq: row.Seq, At: row.At.UTC()}, nil
}

// DeniesForCommit finds the denies that cover head in repo: those made on any
// PR the gate has recorded pointing at head, open or not, on any base branch.
// Only events before seq count. Every deny of the org and every snapshot of
// each denied PR in repo must verify; any failure is an error, because a row
// that can't be read could be the deny that matters. Repository names match
// without case, as on GitHub.
func DeniesForCommit(ctx context.Context, tx pgx.Tx, org, repo, head string, before int64) ([]DenyRecord, error) {
	rows, err := queries.New(tx).EventsByTypeBefore(ctx, queries.EventsByTypeBeforeParams{OrgID: org, Type: TypeDenyRecorded, Seq: before})
	if err != nil {
		return nil, fmt.Errorf("facts: load deny.recorded: %w", err)
	}
	out := make([]DenyRecord, 0)
	seen := make(map[string]bool, len(rows))
	covers := map[int64]bool{}
	for _, row := range rows {
		rec, err := decodeDenyRow(row, org)
		if err != nil {
			return nil, err
		}
		if seen[rec.ID] {
			return nil, fmt.Errorf("%w: facts: deny.recorded seq %d repeats an earlier deny", ErrInvalid, rec.Seq)
		}
		seen[rec.ID] = true
		if !strings.EqualFold(rec.Action.Repo, repo) {
			continue
		}
		covered, known := covers[rec.Action.PR]
		if !known {
			heads, err := PRHeads(ctx, tx, org, rec.Action.Repo, rec.Action.PR, before)
			if err != nil {
				return nil, err
			}
			for _, h := range heads {
				covered = covered || h == head
			}
			covers[rec.Action.PR] = covered
		}
		if covered || rec.Action.Head == head {
			out = append(out, rec)
		}
	}
	return out, nil
}

// PRHeads returns every commit the PR has pointed at, as recorded by its
// verified snapshots before seq, in log order without repeats.
func PRHeads(ctx context.Context, tx pgx.Tx, org, repo string, pr, before int64) ([]string, error) {
	rows, err := queries.New(tx).EventsByTypeSubjectFoldBefore(ctx, queries.EventsByTypeSubjectFoldBeforeParams{
		OrgID: org, Type: TypePRSnapshot, Lower: DenySubject(repo, pr), Seq: before,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load pr.snapshot: %w", err)
	}
	var heads []string
	seen := map[string]bool{}
	for _, row := range rows {
		snap, err := decodeSnapshotRowFold(row, org, pr)
		if err != nil {
			return nil, err
		}
		if !seen[snap.Head] {
			seen[snap.Head] = true
			heads = append(heads, snap.Head)
		}
	}
	return heads, nil
}

func decodeSnapshotRowFold(row queries.Event, org string, pr int64) (PRSnapshot, error) {
	storedRepo, ok := snapshotSubjectRepo(row.Subject, pr)
	if !ok {
		return PRSnapshot{}, fmt.Errorf("%w: pr.snapshot subject %q is malformed", ErrInvalid, row.Subject)
	}
	return decodeSnapshotRow(row, org, storedRepo, pr)
}

// SnapshotForKey returns the latest verified pr.snapshot of key's PR before
// seq that matches key. It is the snapshot a decision settled just before seq
// was judged with, even if the PR has moved on.
func SnapshotForKey(ctx context.Context, tx pgx.Tx, key engine.Key, pr, before int64) (PRSnapshot, error) {
	for {
		snap, seq, err := snapshotBeforeWithSeq(ctx, tx, key.Org, key.Repo, pr, before)
		if err != nil {
			return PRSnapshot{}, err
		}
		if snap.Head == key.Head && snap.Base == key.Base && snap.BaseRef == key.BaseRef {
			return snap, nil
		}
		before = seq
	}
}

// PolicyAt is one verified policy.version row.
type PolicyAt struct {
	Policy engine.Policy
	Hash   string
	Seq    int64
}

// PoliciesSince returns, oldest first, the policy in force just before since
// and every later policy.version before seq. Any row that does not verify is
// an error.
func PoliciesSince(ctx context.Context, tx pgx.Tx, org string, since, before int64) ([]PolicyAt, error) {
	rows, err := queries.New(tx).EventsByTypeBefore(ctx, queries.EventsByTypeBeforeParams{OrgID: org, Type: TypePolicyVersion, Seq: before})
	if err != nil {
		return nil, fmt.Errorf("facts: load policy.version history: %w", err)
	}
	first := -1
	for i, row := range rows {
		if row.Seq < since {
			first = i
		}
	}
	if first < 0 {
		return nil, fmt.Errorf("policy.version before seq %d: %w", since, ErrNotFound)
	}
	out := make([]PolicyAt, 0, len(rows)-first)
	for _, row := range rows[first:] {
		if err := verifyRow(row, org, TypePolicyVersion, "", WriterApp); err != nil {
			return nil, fmt.Errorf("facts: policy.version seq %d: %w", row.Seq, err)
		}
		var pv PolicyVersion
		if err := decodePayload(row.Body, []string{"policy"}, &pv); err != nil {
			return nil, fmt.Errorf("%w: facts: policy.version seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if got := engine.HashPolicy(pv.Policy); got == "" || got != row.Subject || engine.ValidatePolicy(pv.Policy) != nil {
			return nil, fmt.Errorf("%w: facts: policy.version seq %d policy is invalid or does not match its hash", ErrInvalid, row.Seq)
		}
		out = append(out, PolicyAt{Policy: pv.Policy, Hash: row.Subject, Seq: row.Seq})
	}
	return out, nil
}

// PersonRemovedBefore reports whether personID was removed before seq.
func PersonRemovedBefore(ctx context.Context, tx pgx.Tx, org, personID string, seq int64) (bool, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{OrgID: org, Type: TypePersonRemoved, Subject: personID})
	if err != nil {
		return false, fmt.Errorf("facts: load person.removed: %w", err)
	}
	for _, row := range rows {
		if err := verifyRow(row, org, TypePersonRemoved, personID, WriterApp); err != nil {
			return false, fmt.Errorf("facts: person.removed seq %d: %w", row.Seq, err)
		}
		p, err := DecodePersonRemoved(row.Body)
		if err != nil || p.PersonID != personID {
			return false, fmt.Errorf("%w: facts: person.removed seq %d payload is invalid", ErrInvalid, row.Seq)
		}
		if row.Seq < seq {
			return true, nil
		}
	}
	return false, nil
}

// LatestDecisionOpened loads and verifies the decision.opened event for
// decisionID.
func LatestDecisionOpened(ctx context.Context, tx pgx.Tx, org, decisionID string) (DecisionOpened, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID: org, Type: TypeDecisionOpened, Subject: decisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DecisionOpened{}, fmt.Errorf("decision.opened for %q: %w", decisionID, ErrNotFound)
		}
		return DecisionOpened{}, fmt.Errorf("facts: load decision.opened: %w", err)
	}
	return DecisionOpenedAt(ctx, tx, org, row.Seq, decisionID)
}

// SuccessOnCommit returns the decision whose success the GitHub check on (repo,
// head, baseRef) may still show, and the seq up to which its facts were used.
// That is the latest settlement when it passed, or a pass the app recorded after
// it, whose post may have been made without being recorded. id is empty when
// neither exists. A row that does not verify counts as a possible success: the
// caller judges the decision again and never trusts this answer as a pass.
func SuccessOnCommit(ctx context.Context, tx pgx.Tx, org, repo, head, baseRef string) (id string, seq int64, err error) {
	q := queries.New(tx)
	var settledSeq int64
	row, err := q.LatestSettledOnCommit(ctx, queries.LatestSettledOnCommitParams{OrgID: org, Column2: repo, HeadSha: head, BaseRef: baseRef})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return "", 0, err
	default:
		settledSeq = row.Seq
		settled, seq, err := LatestSettled(ctx, tx, org, row.DecisionID)
		if err != nil && !errors.Is(err, ErrInvalid) {
			return "", 0, err
		}
		if err != nil || seq != row.Seq || settled.Passes || settled.Conclusion != "failure" {
			return row.DecisionID, row.Seq, nil
		}
	}
	decisions, err := q.ListDecisionsOnCommit(ctx, queries.ListDecisionsOnCommitParams{OrgID: org, Column2: repo, HeadSha: head})
	if err != nil {
		return "", 0, err
	}
	for _, d := range decisions {
		if d.BaseRef != baseRef || !d.RecordedSeq.Valid || d.RecordedSeq.Int64 < settledSeq {
			continue
		}
		recorded, err := LoadDecisionRecorded(ctx, tx, org, d.DecisionID, d.RecordedSeq.Int64)
		if err != nil && !errors.Is(err, ErrInvalid) {
			return "", 0, err
		}
		if err != nil || recorded.Passes {
			return d.DecisionID, MaxSafeInteger, nil
		}
	}
	return "", 0, nil
}
