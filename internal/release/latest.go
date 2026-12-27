package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// ErrUnverified wraps every release verification failure from DecideLatest.
var ErrUnverified = errors.New("release: verification failed")

// DecideLatest recomputes the decision for key from the org's latest policy,
// the PR's latest snapshot and every recorded verdict and release, as of now.
// decision.combine records exactly this result, so anything that says what
// combine would record must call it too. It returns facts.ErrStale when key is
// no longer current, the facts error when a fact is missing or invalid, and
// ErrUnverified when a release does not verify.
func DecideLatest(ctx context.Context, tx pgx.Tx, key engine.Key, pr int64, now time.Time) (engine.Decision, Verified, error) {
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
	verified, err := Verify(ctx, tx, key.Org, id, in.Releases, now)
	if err != nil {
		return engine.Decision{}, Verified{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(key, pr, class, in.Snapshot)
	return engine.Decide(in.Policy, in.Verdicts, verified.Releases, subject), verified, nil
}
