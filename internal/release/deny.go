package release

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// CommitDeny is one verified deny on a commit and the record it came from. The
// record's reason is untrusted text.
type CommitDeny struct {
	engine.Deny
	Record facts.DenyRecord
}

// EngineDenies returns what the engine needs of denies. It is never nil.
func EngineDenies(denies []CommitDeny) []engine.Deny {
	out := make([]engine.Deny, 0, len(denies))
	for _, d := range denies {
		out = append(out, d.Deny)
	}
	return out
}

// Overrules returns the ReleaseAction.Overrules value that lists every one of
// denies, also when they are too few to stop the change. It is empty when there
// are none.
func Overrules(denies []CommitDeny) string {
	ids := make([]string, 0, len(denies))
	for _, d := range denies {
		ids = append(ids, d.ID)
	}
	slices.Sort(ids)
	return strings.Join(ids, ",")
}

// DenyReader answers which denies cover a commit, for many commits of one org. It
// loads the org's denies once and verifies each signature at most once, when a
// commit it covers is first asked for. Make one per transaction: it remembers
// what that transaction saw.
type DenyReader struct {
	tx       pgx.Tx
	org      string
	before   int64
	records  []facts.DenyRecord
	verified map[string]engine.Deny
	commits  map[string][]CommitDeny
}

// NewDenyReader loads the org's denies made before seq (math.MaxInt64 for now).
// Its errors are those of LoadDenies.
func NewDenyReader(ctx context.Context, tx pgx.Tx, org string, before int64) (*DenyReader, error) {
	records, err := facts.LoadOrgDenies(ctx, tx, org, before)
	if err != nil {
		return nil, unverified("load denies", err)
	}
	return &DenyReader{
		tx: tx, org: org, before: before, records: records,
		verified: map[string]engine.Deny{}, commits: map[string][]CommitDeny{},
	}, nil
}

// Any reports whether the org has a deny at all.
func (r *DenyReader) Any() bool { return len(r.records) > 0 }

// Commit returns the verified denies that cover head in repo, oldest first. The
// slice is never nil without an error. Its errors are those of LoadDenies.
func (r *DenyReader) Commit(ctx context.Context, repo, head string) ([]CommitDeny, error) {
	commit := strings.ToLower(repo) + "\x00" + head
	if out, ok := r.commits[commit]; ok {
		return slices.Clone(out), nil
	}
	records, err := facts.DeniesCovering(ctx, r.tx, r.org, repo, head, r.before, r.records)
	if err != nil {
		return nil, unverified("load denies", err)
	}
	var unseen []facts.DenyRecord
	for _, rec := range records {
		if _, ok := r.verified[rec.ID]; !ok {
			unseen = append(unseen, rec)
		}
	}
	denies, err := VerifyDenies(ctx, r.tx, r.org, unseen, r.before)
	if err != nil {
		return nil, unverified("verify denies", err)
	}
	for _, d := range denies {
		r.verified[d.ID] = d
	}
	out := make([]CommitDeny, 0, len(records))
	for _, rec := range records {
		out = append(out, CommitDeny{Deny: r.verified[rec.ID], Record: rec})
	}
	r.commits[commit] = out
	return slices.Clone(out), nil
}

// LoadDenies returns the verified denies that cover head in repo, using only
// events before seq (math.MaxInt64 for now). The slice is never nil without an
// error, and any deny, snapshot, key or policy fact that cannot be read or
// verified is an error for the whole commit, never "no deny". The error wraps
// ErrUnverified unless the database itself could not answer.
func LoadDenies(ctx context.Context, tx pgx.Tx, org, repo, head string, before int64) ([]engine.Deny, error) {
	reader, err := NewDenyReader(ctx, tx, org, before)
	if err != nil {
		return nil, err
	}
	denies, err := reader.Commit(ctx, repo, head)
	if err != nil {
		return nil, err
	}
	return EngineDenies(denies), nil
}

// VerifyDenies verifies each record as of its own event and returns the engine
// denies. The signer must have been on the release list of the policy in force,
// the action must name that policy, and the key must be one that policy accepts
// for a release. The initiator rule does not apply, because a deny only stops a
// change. A key revoked, or a person removed or taken off the list, later does
// not undo a deny.
//
// Each key's history is loaded once for all of its denies. It holds an entry for
// every deny the key signed, so loading it for each of them would let one person's
// many denies make a commit too slow to judge for everyone.
func VerifyDenies(ctx context.Context, tx pgx.Tx, org string, records []facts.DenyRecord, before int64) ([]engine.Deny, error) {
	out := make([]engine.Deny, 0, len(records))
	if len(records) == 0 {
		return out, nil
	}
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		return nil, fmt.Errorf("load gate.rp_configured: %w", err)
	}
	keys := map[string]facts.CredentialState{}
	for _, rec := range records {
		id := rec.Assertion.CredentialID
		if _, ok := keys[id]; !ok {
			state, err := facts.LoadCredentialState(ctx, tx, org, id)
			if err != nil {
				return nil, fmt.Errorf("deny.recorded seq %d: load credential state: %w", rec.Seq, err)
			}
			keys[id] = state
		}
		policies, err := facts.PoliciesSince(ctx, tx, org, rec.Seq, before)
		if err != nil {
			return nil, err
		}
		person, err := verifyDeny(ctx, tx, org, rp, rec, policies[0], keys[id])
		if err != nil {
			return nil, fmt.Errorf("deny.recorded seq %d: %w", rec.Seq, err)
		}
		needed := policies[0].Policy.DeniesNeeded()
		for _, p := range policies[1:] {
			needed = min(needed, p.Policy.DeniesNeeded())
		}
		out = append(out, engine.Deny{ID: rec.ID, Person: person, Needed: needed})
	}
	return out, nil
}

func verifyDeny(ctx context.Context, tx pgx.Tx, org string, rp facts.GateRPConfigured, rec facts.DenyRecord, inForce facts.PolicyAt, key facts.CredentialState) (string, error) {
	action, rule := rec.Action, inForce.Policy.Release
	if action.PolicyHash != inForce.Hash {
		return "", errors.New("action policy was not in force when it was signed")
	}
	signedAt := rec.At.Unix()
	if signedAt > action.Expires || action.Expires-signedAt > facts.DenyTTLSeconds {
		return "", errors.New("action was signed outside its lifetime")
	}
	digest, err := action.Digest()
	if err != nil {
		return "", fmt.Errorf("action digest: %w", err)
	}
	sig, err := verifyAssertionWith(ctx, tx, org, rp, key, signedAssertion{
		assertion: rec.Assertion, purpose: facts.PurposeDeny, action: rec.ID,
		nonce: action.Nonce, digest: digest, signedAt: rec.At, seq: rec.Seq,
	})
	if err != nil {
		return "", err
	}
	switch {
	case !sig.UserVerified:
		return "", errors.New("user was not verified")
	case sig.SignedAt < sig.UsableAfter:
		return "", errors.New("key was not usable yet")
	case sig.BackupEligible && !rule.AllowSyncedPasskeys:
		return "", errors.New("synced passkeys are not allowed")
	case len(rule.AAGUIDs) > 0 && !slices.Contains(rule.AAGUIDs, sig.AAGUID):
		return "", errors.New("key model is not allowed")
	case !slices.Contains(rule.Approvers, sig.Person):
		return "", errors.New("person was not on the release list")
	}
	return sig.Person, nil
}

// unverified wraps err in ErrUnverified unless the database could not answer,
// in which case asking again may work. An error it does not know counts as
// unverified, so callers fail closed.
func unverified(doing string, err error) error {
	if DatabaseUnavailable(err) {
		return fmt.Errorf("release: %s: %w", doing, err)
	}
	return fmt.Errorf("%w: %s: %w", ErrUnverified, doing, err)
}

// DatabaseUnavailable reports whether err only says that the database could not
// answer, so asking again may work. It is false for a fact that can't be read or
// verified.
func DatabaseUnavailable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code[:min(2, len(pgErr.Code))] {
		case "08", "40", "53", "55", "57", "58":
			return true
		}
		return false
	}
	var connErr *pgconn.ConnectError
	var netErr net.Error
	return errors.As(err, &connErr) || errors.As(err, &netErr) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// CommitCheck is what the denies on a commit do to the success its GitHub check
// may still show for one base branch.
type CommitCheck struct {
	// DecisionID, Key and PR name the decision to post the failure for.
	DecisionID string
	Key        engine.Key
	PR         int64
	// Decision is that decision judged again with the denies now on the commit.
	// It is meaningless when Err is set.
	Decision engine.Decision
	// Err says why it could not be judged. It is never a pass.
	Err error
}

// JudgeCommitCheck says whether the GitHub check on (repo, head, baseRef) must
// turn into a failure. It returns nil when the log proves that the check is
// failing already, when no deny stops the commit, and when the last success the
// signer wrote down still passes: judged again from its own policy, checks and
// releases, the newest snapshot of the same commit and base, and the denies now
// on the commit. In every other case the check may show a success that the denies
// take away, or something could not be verified (Err).
//
// When the signer wrote nothing since the org's first deny, nobody knows which
// success may be showing, so none is kept. decisionID is then the decision to
// post the failure for. An error is returned only when the database could not
// answer.
func JudgeCommitCheck(ctx context.Context, tx pgx.Tx, org, repo, head, baseRef, decisionID string, now time.Time) (*CommitCheck, error) {
	last, err := facts.LastPostOnCommit(ctx, tx, org, repo, head, baseRef)
	if err != nil {
		return nil, fmt.Errorf("release: %w", err)
	}
	if last.Failing {
		return nil, nil
	}
	check := &CommitCheck{DecisionID: last.DecisionID}
	if last.DecisionID == "" {
		check.DecisionID = decisionID
	}
	denies, err := LoadDenies(ctx, tx, org, repo, head, math.MaxInt64)
	if err != nil {
		if !errors.Is(err, ErrUnverified) {
			return nil, err
		}
		check.Err = err
	} else if !engine.DeniesStop(denies) {
		return nil, nil
	}
	opened, err := facts.LatestDecisionOpened(ctx, tx, org, check.DecisionID)
	if err != nil {
		if DatabaseUnavailable(err) {
			return nil, err
		}
		check.Err = errors.Join(check.Err, err)
	}
	check.Key, check.PR = opened.Key, opened.PR
	if check.Err != nil {
		return check, nil
	}
	check.Decision, _, err = JudgeNow(ctx, tx, check.Key, check.PR, now, denies)
	if err != nil {
		if DatabaseUnavailable(err) {
			return nil, err
		}
		check.Err = err
		return check, nil
	}
	if last.DecisionID != "" && check.Decision.Passes() && check.Decision.ID == last.DecisionID {
		return nil, nil
	}
	return check, nil
}

// JudgeNow judges the decision for key again, current or not: from its own policy,
// the newest snapshot of the same commit and base, every verdict and release, and
// denies, which must be the ones now on the commit. Releases that a recorded pass
// counted keep counting. An error is never a pass; ErrKeyRevoked says that a
// release can't be verified only because its key was revoked since.
func JudgeNow(ctx context.Context, tx pgx.Tx, key engine.Key, pr int64, now time.Time, denies []engine.Deny) (engine.Decision, Verified, error) {
	id := engine.DecisionID(key)
	policy, err := facts.PolicyByHash(ctx, tx, key.Org, key.PolicyHash)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	snap, err := facts.SnapshotForKey(ctx, tx, key, pr)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	verdicts, err := facts.VerdictsForDecision(ctx, tx, key.Org, id)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	records, err := facts.ReleaseRecordsForDecision(ctx, tx, key.Org, id)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	passSeq, err := facts.RecordedPassSeq(ctx, tx, key.Org, id)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	verified, err := VerifyCounted(ctx, tx, key.Org, id, records, now, passSeq)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	subject := facts.NewSubject(key, pr, changeclass.Classify(policy, snap), snap, denies)
	return engine.Decide(policy, verdicts, verified.Releases, subject), verified, nil
}
