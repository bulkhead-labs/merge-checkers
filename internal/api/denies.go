package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// denyViews answers what the denies do to the commits one read shows. Make one
// per request: it verifies each deny once, however many rows ask.
//
// Every error is ErrChainInvalid or a failure of the database. None of them, and
// no other path here, ever says "no deny" for a commit whose denies can't be
// verified.
type denyViews struct {
	tx     pgx.Tx
	org    string
	now    time.Time
	reader *release.DenyReader
}

func newDenyViews(ctx context.Context, tx pgx.Tx, org string, now time.Time) (*denyViews, error) {
	reader, err := release.NewDenyReader(ctx, tx, org, math.MaxInt64)
	if err != nil {
		return nil, denyError(err)
	}
	return &denyViews{tx: tx, org: org, now: now.UTC().Truncate(time.Microsecond), reader: reader}, nil
}

func denyError(err error) error {
	if errors.Is(err, release.ErrUnverified) {
		return ErrChainInvalid
	}
	return fmt.Errorf("api: load denies: %w", err)
}

// loadDenies loads the verified denies on a commit before seq.
func loadDenies(ctx context.Context, tx pgx.Tx, org, repo, head string, before int64) ([]release.CommitDeny, error) {
	reader, err := release.NewDenyReader(ctx, tx, org, before)
	if err != nil {
		return nil, denyError(err)
	}
	denies, err := reader.Commit(ctx, repo, head)
	if err != nil {
		return nil, denyError(err)
	}
	return denies, nil
}

// denyJudgement is a decision judged again with every deny now on its commit.
type denyJudgement struct {
	decision engine.Decision
	verified release.Verified
	// overruled holds the deny ids that a counted release lists.
	overruled map[string]bool
}

// judge judges row's decision with denies. It returns nil when no release on it
// can count, so that the denies decide alone:
//   - A key that signed a release was revoked. The signer never posts a success for
//     such a decision either.
//   - The engine calls the decision invalid. That is a normal result, not damage:
//     decision.combine records it as held, for example when the base branch's name
//     is too long for a check name or, before #187, wasn't stored. An invalid
//     decision never passes and can't be released.
//
// A policy, snapshot, verdict or release that can't be verified is ErrChainInvalid
// for such a decision too, because JudgeNow verifies them before it asks the engine.
// A damaged decision.recorded is not an error here: it only stops being proof that a
// release once counted (facts.RecordedPassSeq). An expired release that overruled a
// deny then no longer counts, so the state turns from overruled into stops, never
// the other way.
func (v *denyViews) judge(ctx context.Context, row queries.Decision, denies []release.CommitDeny) (*denyJudgement, error) {
	d, verified, err := release.JudgeNow(ctx, v.tx, rowKey(row), row.Pr, v.now, release.EngineDenies(denies))
	switch {
	case err == nil:
	case errors.Is(err, release.ErrKeyRevoked):
		return nil, nil
	case release.DatabaseUnavailable(err):
		return nil, fmt.Errorf("api: judge denied decision: %w", err)
	default:
		return nil, ErrChainInvalid
	}
	if !d.Valid {
		return nil, nil
	}
	j := &denyJudgement{decision: d, verified: verified, overruled: map[string]bool{}}
	for _, rel := range verified.Releases {
		if res, ok := releaseResultForAction(rel.Action, d); !ok || !res.Counted {
			continue
		}
		ids, _ := engine.ParseOverrules(rel.Action.Overrules)
		for _, id := range ids {
			j.overruled[id] = true
		}
	}
	return j, nil
}

func denyState(denies []release.CommitDeny, j *denyJudgement) (apigen.DenyState, error) {
	switch {
	case len(denies) == 0:
		return apigen.DenyStateNone, nil
	case !engine.DeniesStop(release.EngineDenies(denies)):
		return apigen.DenyStateBelow, nil
	case j == nil || j.decision.Deny == engine.DenyStops:
		return apigen.DenyStateStops, nil
	case j.decision.Deny == engine.DenyOverruled:
		return apigen.DenyStateOverruled, nil
	default:
		return "", ErrChainInvalid
	}
}

// rowDenies loads the denies on row's commit. The row is a projection, so with a
// deny in the org its columns must be the ones its decision id was made from: a
// changed commit must not hide a deny.
func (v *denyViews) rowDenies(ctx context.Context, row queries.Decision) ([]release.CommitDeny, error) {
	if v.reader.Any() && (row.OrgID != v.org || engine.DecisionID(rowKey(row)) != row.DecisionID) {
		return nil, ErrChainInvalid
	}
	denies, err := v.reader.Commit(ctx, row.Repo, row.HeadSha)
	if err != nil {
		return nil, denyError(err)
	}
	return denies, nil
}

// denyRowInfo is what one list row needs from the denies: the denies on its
// commit, its state, and the judgement when a release can count.
type denyRowInfo struct {
	denies []release.CommitDeny
	state  apigen.DenyState
	judged *denyJudgement
}

// row returns the denies on row's commit, its deny state and, when denies
// stop its commit, the decision judged again. It reads and verifies each
// deny once per request, through the shared reader.
func (v *denyViews) row(ctx context.Context, row queries.Decision) (denyRowInfo, error) {
	denies, err := v.rowDenies(ctx, row)
	if err != nil {
		return denyRowInfo{}, err
	}
	var j *denyJudgement
	if engine.DeniesStop(release.EngineDenies(denies)) {
		if j, err = v.judge(ctx, row, denies); err != nil {
			return denyRowInfo{}, err
		}
	}
	state, err := denyState(denies, j)
	if err != nil {
		return denyRowInfo{}, err
	}
	return denyRowInfo{denies: denies, state: state, judged: j}, nil
}

// state is the deny state of row's decision. It judges the decision only when
// denies stop its commit, so an ordinary row costs nothing more.
func (v *denyViews) state(ctx context.Context, row queries.Decision) (apigen.DenyState, error) {
	info, err := v.row(ctx, row)
	if err != nil {
		return "", err
	}
	return info.state, nil
}

// decision is the full view for row's decision, and that decision judged again
// when its commit has denies.
func (v *denyViews) decision(ctx context.Context, row queries.Decision) (apigen.DenyView, *denyJudgement, error) {
	denies, err := v.rowDenies(ctx, row)
	if err != nil {
		return apigen.DenyView{}, nil, err
	}
	var j *denyJudgement
	if len(denies) > 0 {
		if j, err = v.judge(ctx, row, denies); err != nil {
			return apigen.DenyView{}, nil, err
		}
	}
	view, err := buildDenyView(denies, j)
	return view, j, err
}

// commit is the view for the commit and base of key. Its decision may belong to
// another PR on the same commit. Without one the denies decide alone, so the state
// is never overruled.
func (v *denyViews) commit(ctx context.Context, key engine.Key) (apigen.DenyView, error) {
	denies, err := v.reader.Commit(ctx, key.Repo, key.Head)
	if err != nil {
		return apigen.DenyView{}, denyError(err)
	}
	if len(denies) == 0 {
		return buildDenyView(nil, nil)
	}
	row, err := queries.New(v.tx).GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: v.org, DecisionID: engine.DecisionID(key)})
	if errors.Is(err, pgx.ErrNoRows) {
		return buildDenyView(denies, nil)
	}
	if err != nil {
		return apigen.DenyView{}, fmt.Errorf("api: load decision for commit: %w", err)
	}
	view, _, err := v.decision(ctx, row)
	return view, err
}

// buildDeniedBy is the list row's summary of the denies: who denied, how many
// it takes and, when exactly one person denied, their reason. Null when there
// are no denies.
func buildDeniedBy(denies []release.CommitDeny, state apigen.DenyState) *apigen.PRDeniedBy {
	if state == apigen.DenyStateNone {
		return nil
	}
	set := make(map[string]bool, len(denies))
	needed := 0
	for i, d := range denies {
		set[d.Person] = true
		if i == 0 || d.Needed < needed {
			needed = d.Needed
		}
	}
	people := make([]string, 0, len(set))
	for person := range set {
		people = append(people, person)
	}
	sort.Strings(people)
	var reason *string
	if len(denies) == 1 {
		r := denies[0].Record.Action.Reason
		reason = &r
	}
	return &apigen.PRDeniedBy{People: people, Needed: needed, Reason: reason}
}

func buildDenyView(denies []release.CommitDeny, j *denyJudgement) (apigen.DenyView, error) {
	state, err := denyState(denies, j)
	if err != nil {
		return apigen.DenyView{}, err
	}
	view := apigen.DenyView{State: state, Items: make([]apigen.DenyItem, 0, len(denies))}
	people := map[string]bool{}
	for i, d := range denies {
		people[d.Person] = true
		if i == 0 || d.Needed < view.Needed {
			view.Needed = d.Needed
		}
		view.Items = append(view.Items, apigen.DenyItem{
			DenyId: d.ID, Pr: d.Record.Action.PR, HeadSha: d.Record.Action.Head, PersonId: d.Person, Reason: d.Record.Action.Reason, At: d.Record.At,
			Overruled: j != nil && j.overruled[d.ID],
		})
	}
	view.People = len(people)
	return view, nil
}

func rowKey(row queries.Decision) engine.Key {
	return engine.Key{Org: row.OrgID, Repo: row.Repo, Head: row.HeadSha, Base: row.BaseSha, BaseRef: row.BaseRef, PolicyHash: row.PolicyHash}
}

// explainDeniedSummary says that a person denied the PR and what can happen next.
func explainDeniedSummary(requiredApprovals int, releaseAllowed, stale, checksRunning bool) string {
	const base = "Denied: a person denied this pull request; "
	switch {
	case releaseAllowed:
		return base + fmt.Sprintf("a person with a key can release it with %d required approval(s), which overrules the deny.", requiredApprovals)
	case stale:
		return base + "the decision is stale (policy or snapshot changed) and must be re-evaluated before a release is allowed."
	case checksRunning:
		return base + "it can't be released until its checks finish."
	default:
		return base + "the decision is not releasable."
	}
}

// explainOverruledSummary turns the released summary into one that also says the
// release overruled a deny.
func explainOverruledSummary(released string) string {
	const with = "released this decision with a key"
	return strings.Replace(released, with, with+" and overruled a deny", 1)
}
