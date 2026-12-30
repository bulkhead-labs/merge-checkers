package release

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// LoadDenies returns the verified denies that cover head in repo, using only
// events before seq (math.MaxInt64 for now). The slice is never nil without an
// error, and any deny, snapshot, key or policy fact that cannot be read or
// verified is an error for the whole commit, never "no deny". The error wraps
// ErrUnverified unless the database itself could not answer.
func LoadDenies(ctx context.Context, tx pgx.Tx, org, repo, head string, before int64) ([]engine.Deny, error) {
	records, err := facts.DeniesForCommit(ctx, tx, org, repo, head, before)
	if err != nil {
		return nil, unverified("load denies", err)
	}
	denies, err := VerifyDenies(ctx, tx, org, records, before)
	if err != nil {
		return nil, unverified("verify denies", err)
	}
	return denies, nil
}

// VerifyDenies verifies each record as of its own event and returns the engine
// denies. The signer must have been on the release list of the policy in force,
// the action must name that policy, and the key must be one that policy accepts
// for a release. The initiator rule does not apply, because a deny only stops a
// change. A key revoked, or a person removed or taken off the list, later does
// not undo a deny.
func VerifyDenies(ctx context.Context, tx pgx.Tx, org string, records []facts.DenyRecord, before int64) ([]engine.Deny, error) {
	out := make([]engine.Deny, 0, len(records))
	if len(records) == 0 {
		return out, nil
	}
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		return nil, fmt.Errorf("load gate.rp_configured: %w", err)
	}
	for _, rec := range records {
		policies, err := facts.PoliciesSince(ctx, tx, org, rec.Seq, before)
		if err != nil {
			return nil, err
		}
		person, err := verifyDeny(ctx, tx, org, rp, rec, policies[0])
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

func verifyDeny(ctx context.Context, tx pgx.Tx, org string, rp facts.GateRPConfigured, rec facts.DenyRecord, inForce facts.PolicyAt) (string, error) {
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
	sig, err := verifyAssertion(ctx, tx, org, rp, signedAssertion{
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
	// DecisionID, Key and PR name the decision behind that success.
	DecisionID string
	Key        engine.Key
	PR         int64
	// Decision is that decision judged again with the denies now on the commit.
	// It is meaningless when Err is set.
	Decision engine.Decision
	// Err says why it could not be judged. It is never a pass.
	Err error
}

// JudgeCommitCheck finds the decision whose success the GitHub check on (repo,
// head, baseRef) may still show, and judges it again from its own policy, checks
// and releases, the newest snapshot of the same commit and base, and the denies
// now on the commit. It returns nil when no success can be showing, when no deny stops the commit, and when
// the decision still passes. Otherwise the check must turn into a failure:
// either the denies stop it, or something could not be verified (Err).
//
// force says a success may be showing although none is recorded; decisionID is
// then the decision to judge when the log names none. An error is returned only
// when the database could not answer.
func JudgeCommitCheck(ctx context.Context, tx pgx.Tx, org, repo, head, baseRef, decisionID string, now time.Time, force bool) (*CommitCheck, error) {
	id, err := facts.SuccessOnCommit(ctx, tx, org, repo, head, baseRef)
	if err != nil {
		return nil, fmt.Errorf("release: load the commit's last settlement: %w", err)
	}
	if id == "" {
		if !force {
			return nil, nil
		}
		id = decisionID
	}
	check := &CommitCheck{DecisionID: id}
	opened, err := facts.LatestDecisionOpened(ctx, tx, org, id)
	if err != nil {
		if DatabaseUnavailable(err) {
			return nil, err
		}
		check.Err = err
	}
	check.Key, check.PR = opened.Key, opened.PR

	denies, err := LoadDenies(ctx, tx, org, repo, head, math.MaxInt64)
	switch {
	case err != nil && !errors.Is(err, ErrUnverified):
		return nil, err
	case err != nil:
		check.Err = err
		return check, nil
	case !engine.DeniesStop(denies):
		return nil, nil
	case check.Err != nil:
		return check, nil
	}

	d, err := judgeSettled(ctx, tx, check.Key, check.PR, now, denies)
	if err != nil {
		if DatabaseUnavailable(err) {
			return nil, err
		}
		check.Err = err
		return check, nil
	}
	if d.Passes() && d.ID == id {
		return nil, nil
	}
	check.Decision = d
	return check, nil
}

func judgeSettled(ctx context.Context, tx pgx.Tx, key engine.Key, pr int64, now time.Time, denies []engine.Deny) (engine.Decision, error) {
	id := engine.DecisionID(key)
	policy, err := facts.PolicyByHash(ctx, tx, key.Org, key.PolicyHash)
	if err != nil {
		return engine.Decision{}, err
	}
	snap, err := facts.SnapshotForKey(ctx, tx, key, pr)
	if err != nil {
		return engine.Decision{}, err
	}
	verdicts, err := facts.VerdictsForDecision(ctx, tx, key.Org, id)
	if err != nil {
		return engine.Decision{}, err
	}
	records, err := facts.ReleaseRecordsForDecision(ctx, tx, key.Org, id)
	if err != nil {
		return engine.Decision{}, err
	}
	passSeq, err := facts.RecordedPassSeq(ctx, tx, key.Org, id)
	if err != nil {
		return engine.Decision{}, err
	}
	verified, err := VerifyCounted(ctx, tx, key.Org, id, records, now, passSeq)
	if err != nil {
		return engine.Decision{}, err
	}
	subject := facts.NewSubject(key, pr, changeclass.Classify(policy, snap), snap, denies)
	return engine.Decide(policy, verdicts, verified.Releases, subject), nil
}
