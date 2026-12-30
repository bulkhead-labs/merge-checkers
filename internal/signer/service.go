package signer

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// Service answers mint-read-token and settle.
type Service struct {
	pool       *pgxpool.Pool
	app        *gh.AppClient
	verifier   ReleaseVerifier
	locks      lockSet
	unrecorded struct {
		mu    sync.Mutex
		heads map[string]bool
	}
}

// NewService builds a signer service. verifier nil uses WebAuthnVerifier.
func NewService(pool *pgxpool.Pool, app *gh.AppClient, verifier ReleaseVerifier) (*Service, error) {
	if pool == nil {
		return nil, errors.New("signer: database pool is required")
	}
	if app == nil {
		return nil, errors.New("signer: GitHub App client is required")
	}
	if verifier == nil {
		verifier = WebAuthnVerifier{}
	}
	return &Service{pool: pool, app: app, verifier: verifier}, nil
}

// APIError is a transport-level error with an HTTP status and stable code.
type APIError struct {
	Status int
	Code   string
	Detail string
}

func (e *APIError) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

func newAPIError(status int, code, detail string) *APIError {
	return &APIError{Status: status, Code: code, Detail: detail}
}

// lockSet serializes settles per (org, repo, head, base_ref) key.
type lockSet struct {
	mu    sync.Mutex
	items map[string]*lockEntry
}

type lockEntry struct {
	mu   sync.Mutex
	refs int
}

func (l *lockSet) lock(key string) func() {
	l.mu.Lock()
	if l.items == nil {
		l.items = map[string]*lockEntry{}
	}
	e := l.items[key]
	if e == nil {
		e = &lockEntry{}
		l.items[key] = e
	}
	e.refs++
	l.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(l.items, key)
		}
		l.mu.Unlock()
	}
}

// markUnrecordedPost remembers that a check run was sent for the head and
// base branch name but the signer.settled event recording it was not
// appended yet. The idempotency guard is skipped for that (org, repo, head,
// base_ref) until a post is recorded, so a later recompute cannot leave
// GitHub showing the unrecorded post.
func unrecordedKey(org, repo, head, baseRef string) string {
	return org + "\x00" + repo + "\x00" + head + "\x00" + baseRef
}

func (s *Service) markUnrecordedPost(org, repo, head, baseRef string) {
	s.unrecorded.mu.Lock()
	if s.unrecorded.heads == nil {
		s.unrecorded.heads = map[string]bool{}
	}
	s.unrecorded.heads[unrecordedKey(org, repo, head, baseRef)] = true
	s.unrecorded.mu.Unlock()
}

func (s *Service) clearUnrecordedPost(org, repo, head, baseRef string) {
	s.unrecorded.mu.Lock()
	delete(s.unrecorded.heads, unrecordedKey(org, repo, head, baseRef))
	s.unrecorded.mu.Unlock()
}

func (s *Service) hasUnrecordedPost(org, repo, head, baseRef string) bool {
	s.unrecorded.mu.Lock()
	defer s.unrecorded.mu.Unlock()
	return s.unrecorded.heads[unrecordedKey(org, repo, head, baseRef)]
}

// checkRunResult is one posted check run.
type checkRunResult struct {
	ID int64
}

// settleSuccess is the response for a normal settle.
type SettleResponse struct {
	DecisionID string          `json:"decision_id"`
	Conclusion string          `json:"conclusion"`
	CheckRunID int64           `json:"check_run_id"`
	Reasons    []engine.Reason `json:"reasons"`
}

func (s *Service) appendSettled(ctx context.Context, org string, settled facts.SettledFact) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("signer: begin settled fact: %w", err)
	}
	defer tx.Rollback(context.Background())
	if err := appendSigner(ctx, tx, org, events.Draft{Type: facts.TypeSignerSettled, Subject: settled.DecisionID, Payload: settled}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("signer: commit signer.settled: %w", err)
	}
	return nil
}

func appendSigner(ctx context.Context, tx pgx.Tx, org string, draft events.Draft) error {
	log := events.NewLog()
	log.Clock = func() time.Time { return time.Now().UTC() }
	draft.Actor = "signer"
	if _, err := log.Append(ctx, tx, org, draft); err != nil {
		return fmt.Errorf("signer: append %s: %w", draft.Type, err)
	}
	return nil
}

func reasonCodes(reasons []engine.Reason) string {
	if len(reasons) == 0 {
		return "none"
	}
	codes := make([]string, 0, len(reasons))
	for _, r := range reasons {
		codes = append(codes, r.Code)
	}
	sort.Strings(codes)
	// Deduplicate while preserving sorted order.
	out := codes[:0]
	for _, c := range codes {
		if len(out) == 0 || out[len(out)-1] != c {
			out = append(out, c)
		}
	}
	return strings.Join(out, ",")
}

// markdownCodeSpan wraps s in a code span whose fence is longer than any
// backtick run in s, so branch names containing backticks, angle brackets,
// '@' or other Markdown punctuation render as literal text in the check
// summary and cannot inject links, mentions or HTML.
func markdownCodeSpan(s string) string {
	maxRun, run := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
			continue
		}
		run = 0
	}
	fence := strings.Repeat("`", maxRun+1)
	pad := ""
	if len(s) > 0 && (s[0] == '`' || s[len(s)-1] == '`' || s[0] == ' ' || s[len(s)-1] == ' ') {
		pad = " "
	}
	return fence + pad + s + pad + fence
}

func checkSummary(decisionID, baseRef, baseSHA string, reasons []engine.Reason) string {
	return "base_ref: " + markdownCodeSpan(baseRef) + "\nbase_sha: " + baseSHA + "\ndecision_id: " + decisionID + "\nreason_codes: " + reasonCodes(reasons)
}

func shortBaseSHA(base string) string {
	if len(base) > 7 {
		return base[:7]
	}
	return base
}

func checkTitle(title, baseSHA string) string {
	return title + " (base " + shortBaseSHA(baseSHA) + ")"
}

// conclusionFor maps a recomputed decision to a check-run conclusion. success
// is returned only when the decision passes and its id matches the requested
// id. Every other outcome is failure; neutral is never returned.
func conclusionFor(d engine.Decision, requestedID string) (conclusion, title string) {
	if d.Passes() && d.ID == requestedID {
		if d.Deny == engine.DenyOverruled {
			return "success", "Released, overrules a deny"
		}
		if d.Released {
			return "success", "Released"
		}
		return "success", "Approved"
	}
	if !d.Valid || d.ID != requestedID {
		return "failure", "Error"
	}
	if d.Deny == engine.DenyStops {
		return "failure", "Denied"
	}
	switch d.Outcome {
	case engine.OutcomeHeld:
		return "failure", "Held"
	case engine.OutcomePending:
		for _, r := range d.Reasons {
			if r.Code == "needs_person" {
				return "failure", "Needs a person"
			}
		}
		return "failure", "Pending"
	default:
		return "failure", "Error"
	}
}
