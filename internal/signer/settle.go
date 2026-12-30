package signer

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// SettleRequest carries identifiers only. Unknown fields are rejected by the
// HTTP decoder; there is no outcome, verdict, class or signature field.
type SettleRequest struct {
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	BaseRef    string `json:"base_ref"`
	PolicyHash string `json:"policy_hash"`
	DecisionID string `json:"decision_id"`
}

func validText(s string, allowEmpty bool) bool {
	if !utf8.ValidString(s) || (!allowEmpty && s == "") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validLowerHex(s string, lengths ...int) bool {
	okLen := false
	for _, n := range lengths {
		if len(s) == n {
			okLen = true
			break
		}
	}
	if !okLen {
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

func validateSettleRequest(req SettleRequest) *APIError {
	if !validText(req.Org, false) || len(req.Org) > 255 || !validText(req.Repo, false) {
		return newAPIError(400, "invalid_request", "org or repo is malformed")
	}
	if req.PR < 0 || req.PR > 1<<53 {
		return newAPIError(400, "invalid_request", "pr is out of range")
	}
	if !validLowerHex(req.Head, 40, 64) || !validLowerHex(req.Base, 40, 64) ||
		!validLowerHex(req.PolicyHash, 64) || !validLowerHex(req.DecisionID, 64) {
		return newAPIError(400, "invalid_request", "head, base, policy_hash or decision_id is malformed")
	}
	if !checkname.ValidBaseRef(req.BaseRef) {
		return newAPIError(400, "invalid_request", "base_ref is required and must be a valid branch name")
	}
	if checkname.ContextFor(req.BaseRef) == "" {
		return newAPIError(400, "invalid_request", "base_ref cannot be encoded as a valid check name")
	}
	key := engine.Key{
		Org:        req.Org,
		Repo:       req.Repo,
		Head:       req.Head,
		Base:       req.Base,
		BaseRef:    req.BaseRef,
		PolicyHash: req.PolicyHash,
	}
	if got := engine.DecisionID(key); got == "" || got != req.DecisionID {
		return newAPIError(400, "invalid_request", "decision_id does not match the decision key")
	}
	return nil
}

// Settle reloads the facts for req, recomputes the decision with engine.Decide,
// posts the per-base merge-checkers/<branch> check and records signer.settled.
// It never trusts an outcome from the request and never posts success unless
// the recomputed decision passes and its id matches.
func (s *Service) Settle(ctx context.Context, req SettleRequest) (SettleResponse, *APIError) {
	if apiErr := validateSettleRequest(req); apiErr != nil {
		return SettleResponse{}, apiErr
	}

	lockKey := req.Org + "\x00" + strings.ToLower(req.Repo) + "\x00" + req.Head + "\x00" + req.BaseRef
	unlock := s.locks.lock(lockKey)
	defer unlock()

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return SettleResponse{}, s.failClosed(ctx, req, "begin read transaction failed")
	}
	in, err := facts.LoadInput(ctx, tx, req.Org, facts.Request{
		Org:        req.Org,
		Repo:       req.Repo,
		PR:         req.PR,
		Head:       req.Head,
		Base:       req.Base,
		BaseRef:    req.BaseRef,
		PolicyHash: req.PolicyHash,
		DecisionID: req.DecisionID,
	})
	if errors.Is(err, facts.ErrStale) || errors.Is(err, facts.ErrNotFound) {
		if apiErr := s.denyStaleSuccess(ctx, tx, req); apiErr != nil {
			return SettleResponse{}, apiErr
		}
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		if errors.Is(err, facts.ErrStale) {
			return SettleResponse{}, newAPIError(409, "stale", "decision key is not current")
		}
		if errors.Is(err, facts.ErrNotFound) {
			return SettleResponse{}, newAPIError(404, "not_found", "policy or snapshot not found")
		}
		return SettleResponse{}, s.failClosed(ctx, req, "load facts failed")
	}
	releases, err := s.verifier.VerifyReleases(ctx, tx, req.Org, req.DecisionID, in.Releases)
	if err != nil {
		_ = tx.Rollback(ctx)
		return SettleResponse{}, s.failClosed(ctx, req, "release verification failed")
	}
	denies, err := release.LoadDenies(ctx, tx, req.Org, req.Repo, req.Head, math.MaxInt64)
	if err != nil {
		_ = tx.Rollback(ctx)
		return SettleResponse{}, s.failClosed(ctx, req, "deny verification failed")
	}
	_ = tx.Rollback(ctx)

	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(engine.Key{
		Org:        req.Org,
		Repo:       req.Repo,
		Head:       req.Head,
		Base:       req.Base,
		BaseRef:    req.BaseRef,
		PolicyHash: req.PolicyHash,
	}, req.PR, class, in.Snapshot, denies)
	d := engine.Decide(in.Policy, in.Verdicts, releases, subject)
	conclusion, title := conclusionFor(d, req.DecisionID)
	title = checkTitle(title, req.Base)
	passes := d.Passes() && d.ID == req.DecisionID
	desired := facts.SettledFact{
		DecisionID: req.DecisionID,
		Key:        subject.Key,
		Class:      d.Class,
		Outcome:    d.Outcome,
		Passes:     passes,
		Conclusion: conclusion,
		Reasons:    append([]engine.Reason(nil), d.Reasons...),
	}
	// A retry or recovery sweep can re-send a settle for facts whose current
	// conclusion is already the latest signer.settled at or after the latest
	// decision.recorded. Return that settlement instead of posting a duplicate
	// GitHub check run or appending a duplicate signer.settled event, unless
	// this process posted a check run on the head and failed to record it.
	if !s.hasUnrecordedPost(req.Org, req.Repo, req.Head, req.BaseRef) {
		if existing, ok := s.existingCurrentSettlement(ctx, req.Org, req.DecisionID, desired); ok {
			return SettleResponse{
				DecisionID: req.DecisionID,
				Conclusion: existing.Conclusion,
				CheckRunID: existing.CheckRunID,
				Reasons:    append([]engine.Reason(nil), existing.Reasons...),
			}, nil
		}
	}
	if conclusion == "success" {
		if apiErr := s.announceSuccess(ctx, req, subject.Key, denies); apiErr != nil {
			return SettleResponse{}, apiErr
		}
	}
	run, err := s.postCheckRun(ctx, req, conclusion, title, checkSummary(req.DecisionID, req.BaseRef, req.Base, d.Reasons))
	if err != nil {
		return SettleResponse{}, mapGitHubError("post check run", err)
	}
	settled := desired
	settled.CheckRunID = run.ID
	if err := s.appendSettled(ctx, req.Org, settled); err != nil {
		return SettleResponse{}, newAPIError(500, "recompute_error", "recording signer.settled failed")
	}
	s.clearUnrecordedPost(req.Org, req.Repo, req.Head, req.BaseRef)
	return SettleResponse{
		DecisionID: req.DecisionID,
		Conclusion: conclusion,
		CheckRunID: run.ID,
		Reasons:    append([]engine.Reason(nil), d.Reasons...),
	}, nil
}

// announceSuccess writes signer.posting before a success is posted, once the org
// has a deny. From then on the log says that a check may show a success before it
// can, whatever happens to the post, its answer or this process. An org without
// denies has nothing to take back later that its first deny doesn't cover: see
// facts.LastPostOnCommit.
//
// It holds the org's log and reads the denies once more. A deny that was written
// since the decision was judged stops the post here. One that comes later finds
// signer.posting, so deny.apply asks for a settle, which waits for this one.
func (s *Service) announceSuccess(ctx context.Context, req SettleRequest, key engine.Key, judged []engine.Deny) *APIError {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := queries.New(tx)
		if anyDeny, err := q.OrgHasDeny(ctx, req.Org); err != nil || !anyDeny {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT seq FROM public.mc_lock_head($1::text)`, req.Org); err != nil {
			return err
		}
		denies, err := release.LoadDenies(ctx, tx, req.Org, req.Repo, req.Head, math.MaxInt64)
		if err != nil {
			return err
		}
		if !slices.Equal(denies, judged) {
			return errors.New("signer: the denies on the commit changed")
		}
		last, err := facts.LastPostOnCommit(ctx, tx, req.Org, req.Repo, req.Head, req.BaseRef)
		if err != nil {
			return err
		}
		if last.Posting && last.DecisionID == req.DecisionID {
			// An earlier attempt wrote it already.
			return nil
		}
		return appendSigner(ctx, tx, req.Org, events.Draft{
			Type: facts.TypeSignerPosting, Subject: req.DecisionID, Payload: facts.PostingFact{DecisionID: req.DecisionID, Key: key},
		})
	})
	if err != nil {
		// Nothing was posted. The caller retries and judges again.
		return newAPIError(500, "recompute_error", "recording signer.posting failed")
	}
	return nil
}

// denyStaleSuccess handles a request whose decision is no longer current. The
// GitHub check on the commit may still show a success, and a deny must take that
// away. Unless the log proves that the check is failing or that its success still
// counts (release.JudgeCommitCheck), it posts a failure and records it. It never
// posts success. It returns nil when the caller should give
// its usual answer, and closes tx before it posts.
func (s *Service) denyStaleSuccess(ctx context.Context, tx pgx.Tx, req SettleRequest) *APIError {
	check, err := release.JudgeCommitCheck(ctx, tx, req.Org, req.Repo, req.Head, req.BaseRef, req.DecisionID, time.Now())
	_ = tx.Rollback(ctx)
	if err != nil {
		// The database could not answer. The caller retries.
		return newAPIError(500, "recompute_error", "checking for a denied success failed")
	}
	if check == nil {
		return nil
	}
	title := "Error"
	settled := facts.SettledFact{
		DecisionID: check.DecisionID,
		Key:        check.Key,
		Outcome:    engine.OutcomeHeld,
		Reasons:    []engine.Reason{{Code: "recompute_error"}},
	}
	if check.Err == nil {
		_, title = conclusionFor(check.Decision, check.DecisionID)
		if check.Decision.Passes() {
			// A release overrules the denies, but the PR moved on before the signer
			// could post that, so what the check shows is older than the release.
			title = "Denied"
		}
		settled.Class = check.Decision.Class
		settled.Outcome = check.Decision.Outcome
		settled.Reasons = append([]engine.Reason(nil), check.Decision.Reasons...)
	}
	if engine.DecisionID(settled.Key) != settled.DecisionID {
		// The decision behind the success cannot be read, so the failure is
		// recorded under the one that was asked for.
		settled.DecisionID = req.DecisionID
		settled.Key = engine.Key{Org: req.Org, Repo: req.Repo, Head: req.Head, Base: req.Base, BaseRef: req.BaseRef, PolicyHash: req.PolicyHash}
	}
	settled.Passes = false
	settled.Conclusion = "failure"
	post := req
	post.DecisionID = settled.DecisionID
	run, err := s.postCheckRun(ctx, post, "failure", checkTitle(title, settled.Key.Base), checkSummary(settled.DecisionID, req.BaseRef, settled.Key.Base, settled.Reasons))
	if err != nil {
		return mapGitHubError("post check run", err)
	}
	settled.CheckRunID = run.ID
	if err := s.appendSettled(ctx, req.Org, settled); err != nil {
		return newAPIError(500, "recompute_error", "recording signer.settled failed")
	}
	s.clearUnrecordedPost(req.Org, req.Repo, req.Head, req.BaseRef)
	return nil
}

// failClosed posts a failure check run with title Error on a current key and
// returns recompute_error. If posting itself fails it returns github_error.
func (s *Service) failClosed(ctx context.Context, req SettleRequest, detail string) *APIError {
	reasons := []engine.Reason{{Code: "recompute_error"}}
	desired := facts.SettledFact{
		DecisionID: req.DecisionID,
		Key: engine.Key{
			Org:        req.Org,
			Repo:       req.Repo,
			Head:       req.Head,
			Base:       req.Base,
			BaseRef:    req.BaseRef,
			PolicyHash: req.PolicyHash,
		},
		Outcome:    engine.OutcomeHeld,
		Passes:     false,
		Conclusion: "failure",
		Reasons:    reasons,
	}
	if !s.hasUnrecordedPost(req.Org, req.Repo, req.Head, req.BaseRef) {
		if _, ok := s.existingCurrentSettlement(ctx, req.Org, req.DecisionID, desired); ok {
			return newAPIError(500, "recompute_error", detail)
		}
	}
	run, err := s.postCheckRun(ctx, req, "failure", checkTitle("Error", req.Base), checkSummary(req.DecisionID, req.BaseRef, req.Base, reasons))
	if err != nil {
		return mapGitHubError("post check run", err)
	}
	settled := desired
	settled.CheckRunID = run.ID
	// Recording the settled fact is best effort when loading failed; the
	// failure check run is already posted and this returns recompute_error. If
	// recording fails the head stays marked unrecorded so the next settle
	// re-posts instead of trusting an older settlement.
	if err := s.appendSettled(ctx, req.Org, settled); err == nil {
		s.clearUnrecordedPost(req.Org, req.Repo, req.Head, req.BaseRef)
	}
	return newAPIError(500, "recompute_error", detail)
}

// existingCurrentSettlement reports whether the latest signer.settled for
// decisionID already records exactly want and is at or after the latest
// decision.recorded event. Once the org has a deny, a failure must also be the
// last thing the signer wrote about the check (facts.LastPostOnCommit), or a
// success may be showing. There must be no later signer.settled on the same org,
// repository, head SHA and base_ref under another decision with a different
// policy hash. GitHub's check belongs to the head SHA and per-base check name:
// if a reinstated policy's decision (a later policy.version with an older
// policy hash, A->B->A) settled the same head and base_ref after this one,
// posting this decision's conclusion again is required to keep that check
// consistent with the current decision. A later settlement for a different
// base_ref posts a different per-base check name, so it does not require a
// re-post (#187). The check is an idempotency guard only: a read failure is
// treated as no existing settlement so the fail-closed settle path still runs.
// The signer holds its per-(head, base_ref) lock around Settle, so a single
// signer never races two posts for the same check.
func (s *Service) existingCurrentSettlement(ctx context.Context, org, decisionID string, want facts.SettledFact) (facts.SettledFact, bool) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts.SettledFact{}, false
	}
	defer tx.Rollback(context.Background())
	existing, settledSeq, err := facts.LatestSettled(ctx, tx, org, decisionID)
	if err != nil {
		return facts.SettledFact{}, false
	}
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    facts.TypeDecisionRecorded,
		Subject: decisionID,
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return facts.SettledFact{}, false
	}
	if err == nil && settledSeq < row.Seq {
		return facts.SettledFact{}, false
	}
	if !sameSettledFact(existing, want) {
		return facts.SettledFact{}, false
	}
	if want.Conclusion == "failure" {
		anyDeny, err := queries.New(tx).OrgHasDeny(ctx, org)
		if err != nil {
			return facts.SettledFact{}, false
		}
		if anyDeny {
			last, err := facts.LastPostOnCommit(ctx, tx, org, want.Key.Repo, want.Key.Head, want.Key.BaseRef)
			if err != nil || !last.Failing {
				return facts.SettledFact{}, false
			}
		}
	}
	var laterOnHead bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM public.decisions o
			JOIN public.events ss ON ss.org_id = o.org_id
			  AND ss.type = $2
			  AND ss.subject = o.decision_id
			  AND ss.writer = $3
			WHERE o.org_id = $1
			  AND o.decision_id <> $4
			  AND o.repo = $6
			  AND o.head_sha = $7
			  AND o.base_ref = $9
			  AND o.policy_hash IS DISTINCT FROM $8
			  AND ss.seq > $5::bigint
		)`, org, facts.TypeSignerSettled, facts.WriterSigner, decisionID, settledSeq,
		want.Key.Repo, want.Key.Head, want.Key.PolicyHash, want.Key.BaseRef).Scan(&laterOnHead)
	if err != nil || laterOnHead {
		return facts.SettledFact{}, false
	}
	return existing, true
}

func sameSettledFact(a, b facts.SettledFact) bool {
	if a.DecisionID != b.DecisionID || a.Key != b.Key || a.Class != b.Class ||
		a.Outcome != b.Outcome || a.Passes != b.Passes || a.Conclusion != b.Conclusion ||
		len(a.Reasons) != len(b.Reasons) {
		return false
	}
	for i := range a.Reasons {
		if a.Reasons[i] != b.Reasons[i] {
			return false
		}
	}
	return true
}

// postCheckRun mints a repo-scoped token with only checks:write and creates
// the per-base merge-checkers/<branch> check run on req.Head. The plain
// merge-checkers name is never posted. The token is never returned. The post
// counts as unrecorded from before it is sent, because an error doesn't say that
// GitHub refused it.
func (s *Service) postCheckRun(ctx context.Context, req SettleRequest, conclusion, title, summary string) (checkRunResult, error) {
	checkContext := checkname.ContextFor(req.BaseRef)
	if checkContext == "" {
		return checkRunResult{}, errors.New("signer: base_ref cannot be encoded as a check name")
	}
	inst, err := s.app.RepoInstallation(ctx, req.Org, req.Repo)
	if err != nil {
		return checkRunResult{}, err
	}
	perms := map[string]string{"checks": "write"}
	tok, err := s.app.CreateInstallationToken(ctx, inst.GetID(), clonePermissions(perms), []string{req.Repo})
	if err != nil {
		return checkRunResult{}, err
	}
	if _, err := verifyToken(tok, perms, req.Repo, true); err != nil {
		return checkRunResult{}, err
	}
	ic, err := s.checkClient(tok.GetToken())
	if err != nil {
		return checkRunResult{}, err
	}
	status := "completed"
	externalID := req.DecisionID
	s.markUnrecordedPost(req.Org, req.Repo, req.Head, req.BaseRef)
	run, err := ic.CreateCheckRun(ctx, req.Org, req.Repo, gogithub.CreateCheckRunOptions{
		Name:       checkContext,
		HeadSHA:    req.Head,
		ExternalID: &externalID,
		Status:     &status,
		Conclusion: &conclusion,
		Output: &gogithub.CheckRunOutput{
			Title:   &title,
			Summary: &summary,
		},
	})
	if err != nil {
		return checkRunResult{}, err
	}
	return checkRunResult{ID: run.GetID()}, nil
}

func (s *Service) checkClient(token string) (*gh.InstallationClient, error) {
	// The AppClient holds the same underlying base client; build an
	// installation client through it.
	return s.app.InstallationClient(token)
}
