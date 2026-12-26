package signer

import (
	"context"
	"errors"
	"unicode"
	"unicode/utf8"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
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
	key := engine.Key{
		Org:        req.Org,
		Repo:       req.Repo,
		Head:       req.Head,
		Base:       req.Base,
		PolicyHash: req.PolicyHash,
	}
	if got := engine.DecisionID(key); got == "" || got != req.DecisionID {
		return newAPIError(400, "invalid_request", "decision_id does not match the decision key")
	}
	return nil
}

// Settle reloads the facts for req, recomputes the decision with engine.Decide,
// posts merge-checkers and records signer.settled. It never trusts an outcome
// from the request and never posts success unless the recomputed decision
// passes and its id matches.
func (s *Service) Settle(ctx context.Context, req SettleRequest) (SettleResponse, *APIError) {
	if apiErr := validateSettleRequest(req); apiErr != nil {
		return SettleResponse{}, apiErr
	}

	lockKey := req.Org + "\x00" + req.Repo + "\x00" + req.Head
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
		PolicyHash: req.PolicyHash,
		DecisionID: req.DecisionID,
	})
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
	_ = tx.Rollback(ctx)

	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(engine.Key{
		Org:        req.Org,
		Repo:       req.Repo,
		Head:       req.Head,
		Base:       req.Base,
		PolicyHash: req.PolicyHash,
	}, req.PR, class, in.Snapshot)
	d := engine.Decide(in.Policy, in.Verdicts, releases, subject)
	conclusion, title := conclusionFor(d, req.DecisionID)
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
	if !s.hasUnrecordedPost(req.Org, req.Repo, req.Head) {
		if existing, ok := s.existingCurrentSettlement(ctx, req.Org, req.DecisionID, desired); ok {
			return SettleResponse{
				DecisionID: req.DecisionID,
				Conclusion: existing.Conclusion,
				CheckRunID: existing.CheckRunID,
				Reasons:    append([]engine.Reason(nil), existing.Reasons...),
			}, nil
		}
	}
	run, err := s.postCheckRun(ctx, req, conclusion, title, checkSummary(req.DecisionID, d.Reasons))
	if err != nil {
		return SettleResponse{}, mapGitHubError("post check run", err)
	}
	s.markUnrecordedPost(req.Org, req.Repo, req.Head)
	settled := desired
	settled.CheckRunID = run.ID
	if err := s.appendSettled(ctx, req.Org, settled); err != nil {
		return SettleResponse{}, newAPIError(500, "recompute_error", "recording signer.settled failed")
	}
	s.clearUnrecordedPost(req.Org, req.Repo, req.Head)
	return SettleResponse{
		DecisionID: req.DecisionID,
		Conclusion: conclusion,
		CheckRunID: run.ID,
		Reasons:    append([]engine.Reason(nil), d.Reasons...),
	}, nil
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
			PolicyHash: req.PolicyHash,
		},
		Outcome:    engine.OutcomeHeld,
		Passes:     false,
		Conclusion: "failure",
		Reasons:    reasons,
	}
	if !s.hasUnrecordedPost(req.Org, req.Repo, req.Head) {
		if _, ok := s.existingCurrentSettlement(ctx, req.Org, req.DecisionID, desired); ok {
			return newAPIError(500, "recompute_error", detail)
		}
	}
	run, err := s.postCheckRun(ctx, req, "failure", "Error", checkSummary(req.DecisionID, reasons))
	if err != nil {
		return mapGitHubError("post check run", err)
	}
	s.markUnrecordedPost(req.Org, req.Repo, req.Head)
	settled := desired
	settled.CheckRunID = run.ID
	// Recording the settled fact is best effort when loading failed; the
	// failure check run is already posted and this returns recompute_error. If
	// recording fails the head stays marked unrecorded so the next settle
	// re-posts instead of trusting an older settlement.
	if err := s.appendSettled(ctx, req.Org, settled); err == nil {
		s.clearUnrecordedPost(req.Org, req.Repo, req.Head)
	}
	return newAPIError(500, "recompute_error", detail)
}

// existingCurrentSettlement reports whether the latest signer.settled for
// decisionID already records exactly want and is at or after the latest
// decision.recorded event, with no later signer.settled on the same org,
// repository and head SHA under another decision with a different policy
// hash. GitHub's check belongs to the head SHA, not to one decision: if a
// reinstated policy's decision (a later policy.version with an older policy
// hash, A->B->A) settled the same head after this one, posting this decision's
// conclusion again is required to keep the GitHub check consistent with the
// current decision. A later settlement under the same policy hash (two open
// PRs sharing one head with different bases) is ignored so retries and
// recovery do not alternate the head's check forever (shared-head weakness
// tracked in #187). The check is an idempotency guard only: a read failure is
// treated as no existing settlement so the fail-closed settle path still runs.
// The signer holds its per-head lock around Settle, so a single signer never
// races two posts for the same head.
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
	var laterOnHead bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM public.events ss
			WHERE ss.org_id = $1
			  AND ss.type = $2
			  AND ss.writer = $3
			  AND ss.subject <> $4
			  AND ss.seq > $5::bigint
			  AND (convert_from(ss.body, 'UTF8')::jsonb -> 'payload' -> 'key' ->> 'repo') = $6
			  AND (convert_from(ss.body, 'UTF8')::jsonb -> 'payload' -> 'key' ->> 'head') = $7
			  AND (convert_from(ss.body, 'UTF8')::jsonb -> 'payload' -> 'key' ->> 'policy_hash') IS DISTINCT FROM $8
		)`, org, facts.TypeSignerSettled, facts.WriterSigner, decisionID, settledSeq,
		want.Key.Repo, want.Key.Head, want.Key.PolicyHash).Scan(&laterOnHead)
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
// the merge-checkers check run on req.Head. The token is never returned.
func (s *Service) postCheckRun(ctx context.Context, req SettleRequest, conclusion, title, summary string) (checkRunResult, error) {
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
	run, err := ic.CreateCheckRun(ctx, req.Org, req.Repo, gogithub.CreateCheckRunOptions{
		Name:       CheckName,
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
