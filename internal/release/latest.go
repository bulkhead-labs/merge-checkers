package release

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// ErrUnverified wraps every release or deny that failed verification.
var ErrUnverified = errors.New("release: verification failed")

// DecideLatest recomputes the decision for key from the org's latest policy,
// the PR's latest snapshot, every recorded verdict and release, and every deny
// on the commit, as of now. decision.combine records exactly this result, so
// anything that says what combine would record must call it too. passSeq is the
// decision.recorded that is in force when it passes, else 0: on a commit with
// denies the releases it counted keep counting (VerifyCounted), so an expired
// request or a key revoked later never undoes a release that overruled a deny.
// It returns facts.ErrStale when key is no longer current, the facts error when a
// fact is missing or invalid, and ErrUnverified when a release or a deny does not
// verify.
func DecideLatest(ctx context.Context, tx pgx.Tx, key engine.Key, pr int64, now time.Time, passSeq int64) (engine.Decision, Verified, error) {
	id := engine.DecisionID(key)
	in, err := facts.LoadInput(ctx, tx, key.Org, facts.Request{
		Org:        key.Org,
		Repo:       key.Repo,
		PR:         pr,
		Head:       key.Head,
		Base:       key.Base,
		BaseRef:    key.BaseRef,
		PolicyHash: key.PolicyHash,
		DecisionID: id,
	})
	if err != nil {
		return engine.Decision{}, Verified{}, fmt.Errorf("load decision facts: %w", err)
	}
	denies, err := LoadDenies(ctx, tx, key.Org, key.Repo, key.Head, math.MaxInt64)
	if err != nil {
		return engine.Decision{}, Verified{}, err
	}
	if len(denies) == 0 {
		passSeq = 0
	}
	verified, err := VerifyCounted(ctx, tx, key.Org, id, in.Releases, now, passSeq)
	if err != nil {
		return engine.Decision{}, Verified{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(key, pr, class, in.Snapshot, denies)
	return engine.Decide(in.Policy, in.Verdicts, verified.Releases, subject), verified, nil
}
