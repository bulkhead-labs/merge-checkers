package play

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	defaultDecisionTimeout = 90 * time.Second
	defaultCheckTimeout    = 30 * time.Second
	releaseAfterMergeWait  = 5 * time.Second
	pollInterval           = 50 * time.Millisecond
	decisionPollInterval   = 200 * time.Millisecond
)

// Stack is the ready stack's non-secret connection information, copied from
// stack.json by cmd/mc so internal/play never imports internal/devstack.
type Stack struct {
	Name         string
	Dir          string
	GhfakeAPIURL string
	GhfakeGitURL string
	AppURL       string
	AppID        string
	ModelURL     string
}

// Options configures one playground run.
type Options struct {
	Stack           Stack
	ControlToken    string
	InviteURL       string
	SetupCode       string
	ReadToken       string
	ProposeToken    string
	ModelScriptPath string
	Stdout          io.Writer
	Stderr          io.Writer
	// Secrets collects values redacted from failure diagnostics. cmd/mc may
	// pass a set it also uses for supervisor failures.
	Secrets         *demo.SecretSet
	SupervisorLog   func() []byte
	DecisionTimeout time.Duration
	CheckTimeout    time.Duration
}

type runner struct {
	opts      Options
	secrets   *demo.SecretSet
	stdout    io.Writer
	stderr    io.Writer
	n         *Narrator
	appOrigin string
	appURL    string
	modelBase string
	stream    *demo.EventStream
	client    *http.Client
	world     *demo.World
	state     *State
	step      string
	// releaseWait bounds how long a 200 merge answer waits for the matching
	// release.recorded event to arrive on the stream.
	releaseWait time.Duration
}

// Run performs (or resumes) the seeded playground against the ready stack and
// stays running until ctx is canceled or a step fails. On a failed step it
// prints scrubbed diagnostics and returns a *demo.Failure. Ctrl-C/SIGINT and
// other context cancellation return nil and leave state on disk.
func Run(ctx context.Context, opts Options) error {
	r, err := newRunner(ctx, opts, false)
	if err != nil {
		if isReadTokenExpired(err) {
			name := opts.Stack.Name
			if name == "" {
				name = "play"
			}
			NewNarrator(opts.Stdout).Line("Read token expired (24 h). State is kept; run mc play --name %s again to continue.", name)
			return nil
		}
		return fail(opts, r, "prepare", err)
	}
	if err := r.runSeeded(ctx); err != nil {
		if ctx.Err() != nil {
			r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
			return nil
		}
		if isReadTokenExpired(err) {
			r.n.Line("Read token expired (24 h). State is kept; run mc play --name %s again to continue.", r.stackName())
			return nil
		}
		var f *demo.Failure
		if errors.As(err, &f) {
			return err
		}
		return fail(opts, r, r.step, err)
	}
	if r.state != nil && r.state.Stage == StagePR3Settled {
		line, err := r.stepsCompleteLine(ctx)
		if err != nil {
			if ctx.Err() != nil {
				r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
				return nil
			}
			if isReadTokenExpired(err) {
				r.n.Line("Read token expired (24 h). State is kept; run mc play --name %s again to continue.", r.stackName())
				return nil
			}
			return fail(opts, r, "read playground status", err)
		}
		r.n.Line("%s", line)
	}
	r.n.Line("Leave this running to click around; Ctrl-C stops the stack and keeps state. Resume: mc play --name %s", r.stackName())
	last := int64(0)
	for _, ev := range r.stream.Snapshot() {
		if ev.Seq > last {
			last = ev.Seq
		}
	}
	r.setStep("tail event stream")
	if err := r.tailEvents(ctx, last); err != nil {
		if ctx.Err() != nil {
			r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
			return nil
		}
		if isReadTokenExpired(err) {
			r.n.Line("Read token expired (24 h). State is kept; run mc play --name %s again to continue.", r.stackName())
			return nil
		}
		var f *demo.Failure
		if errors.As(err, &f) {
			return err
		}
		return fail(opts, r, "tail event stream", err)
	}
	r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
	return nil
}

// errReadTokenExpired marks only failures of the read token (the event stream
// and read-only GETs). A rejected propose or ghfake token is not a read-token
// expiry and must not print the 24 h token message.
var errReadTokenExpired = errors.New("play: read token rejected")

type readTokenError struct{ err error }

func (e *readTokenError) Error() string        { return e.err.Error() }
func (e *readTokenError) Unwrap() error        { return e.err }
func (e *readTokenError) Is(target error) bool { return target == errReadTokenExpired }

func markReadTokenError(err error) error {
	if err == nil || errors.Is(err, errReadTokenExpired) {
		return err
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unauthenticated") || strings.Contains(msg, "token is no longer valid") {
		return &readTokenError{err: err}
	}
	return err
}

func isReadTokenExpired(err error) bool {
	return errors.Is(err, errReadTokenExpired)
}

// RunNoSeed prints the stack header and bootstrap invite and waits until ctx
// is canceled. It seeds no ghfake world, policy or PRs.
func RunNoSeed(ctx context.Context, opts Options) error {
	r, err := newRunner(ctx, opts, true)
	if err != nil {
		return fail(opts, r, "prepare", err)
	}
	r.n.Print(Render(Output{
		Name:            r.stackName(),
		StackDir:        opts.Stack.Dir,
		AppOrigin:       r.appOrigin,
		AppURL:          opts.Stack.AppURL,
		GhfakeAPIURL:    opts.Stack.GhfakeAPIURL,
		GhfakeGitURL:    opts.Stack.GhfakeGitURL,
		InviteURL:       opts.InviteURL,
		SetupCode:       opts.SetupCode,
		ModelScriptPath: opts.ModelScriptPath,
		NoSeed:          true,
	}))
	<-ctx.Done()
	r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
	return nil
}

func newRunner(ctx context.Context, opts Options, noSeed bool) (*runner, error) {
	if opts.Stack.Dir == "" {
		return nil, errors.New("play: stack directory is required")
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = opts.Stdout
	}
	if opts.DecisionTimeout <= 0 {
		opts.DecisionTimeout = defaultDecisionTimeout
	}
	if opts.CheckTimeout <= 0 {
		opts.CheckTimeout = defaultCheckTimeout
	}
	secrets := opts.Secrets
	if secrets == nil {
		secrets = demo.NewSecretSet()
		opts.Secrets = secrets
	}
	secrets.Add(opts.ControlToken)
	secrets.Add(opts.ReadToken)
	secrets.Add(opts.ProposeToken)
	if err := RegisterInviteSecrets(secrets, opts.InviteURL); err != nil {
		return nil, err
	}
	AddSetupCodeSecrets(secrets, opts.SetupCode)
	origin, err := LocalOrigin(opts.Stack.AppURL)
	if err != nil {
		return nil, err
	}
	r := &runner{
		opts:        opts,
		secrets:     secrets,
		stdout:      opts.Stdout,
		stderr:      opts.Stderr,
		n:           NewNarrator(opts.Stdout),
		appOrigin:   origin,
		appURL:      strings.TrimRight(opts.Stack.AppURL, "/"),
		client:      &http.Client{Timeout: 20 * time.Second},
		step:        "prepare",
		releaseWait: releaseAfterMergeWait,
	}
	if noSeed {
		return r, nil
	}
	modelBase, err := ModelBaseURL(opts.Stack.ModelURL)
	if err != nil {
		return r, err
	}
	r.modelBase = modelBase
	if opts.Stack.AppURL == "" {
		return r, errors.New("play: stack has no app URL")
	}
	if opts.ReadToken == "" || opts.ProposeToken == "" {
		return r, errors.New("play: read and propose tokens are required")
	}
	if opts.ControlToken == "" {
		return r, errors.New("play: ghfake control token is required")
	}
	stream, err := demo.StartEventStream(ctx, r.appURL, opts.ReadToken)
	if err != nil {
		return r, markReadTokenError(err)
	}
	r.stream = stream
	return r, nil
}

func (r *runner) stackName() string {
	if r.opts.Stack.Name != "" {
		return r.opts.Stack.Name
	}
	return "play"
}

// freshHint names the reset command for this stack; the default stack prints
// the exact "run mc play --fresh" phrase.
func (r *runner) freshHint() string {
	if name := r.stackName(); name != "play" {
		return fmt.Sprintf("run mc play --name %s --fresh", name)
	}
	return "run mc play --fresh"
}

func fail(opts Options, r *runner, step string, err error) error {
	secrets := opts.Secrets
	if secrets == nil && r != nil {
		secrets = r.secrets
	}
	if secrets == nil {
		secrets = demo.NewSecretSet()
	}
	secrets.Add(opts.ControlToken)
	secrets.Add(opts.InviteURL)
	_ = RegisterInviteSecrets(secrets, opts.InviteURL)
	AddSetupCodeSecrets(secrets, opts.SetupCode)
	secrets.Add(opts.ReadToken)
	secrets.Add(opts.ProposeToken)
	f := &demo.Failure{
		Program:  "mc play",
		Step:     step,
		Err:      err,
		StackDir: opts.Stack.Dir,
		Secrets:  secrets.Values(),
	}
	if opts.SupervisorLog != nil {
		f.SupervisorLog = string(opts.SupervisorLog())
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = opts.Stdout
	}
	if stderr != nil {
		f.Print(stderr)
	}
	return f
}

// step is the current failure step name, recorded on the runner so Run can
// report the failed stage.
func (r *runner) setStep(step string) { r.step = step }

func (r *runner) runSeeded(ctx context.Context) error {
	r.setStep("load play state")
	state, err := LoadState(r.opts.Stack.Dir)
	fresh := false
	switch {
	case errors.Is(err, ErrNoState):
		setup, ferr := r.hasSetupEvents(ctx)
		if ferr != nil {
			return ferr
		}
		if setup {
			return fmt.Errorf("play state is missing after setup; %s", r.freshHint())
		}
		fresh = true
	case err != nil:
		return err
	default:
		if !state.WorldReady {
			return fmt.Errorf("play state has no prepared ghfake world; %s", r.freshHint())
		}
		r.state = state
	}

	if fresh {
		r.setStep("prepare ghfake world")
		world, err := r.setupWorld(ctx)
		if err != nil {
			return fmt.Errorf("%w; if a previous playground run already created this ghfake world without saved state, %s", err, r.freshHint())
		}
		r.world = world
	}
	if r.state == nil {
		r.state = &State{V: StateVersion, Org: Org, Repo: Repo}
	}
	if fresh && r.opts.InviteURL == "" {
		return errors.New("stack printed no bootstrap invite URL; run mc play --fresh to reset")
	}
	// Load the whole event log up to its current head before any stage reads
	// it, so a resumed stream never starts with a half-loaded snapshot.
	if err := r.syncEventLog(ctx); err != nil {
		return err
	}
	summary, err := r.resumedSummary(ctx)
	if err != nil {
		return err
	}
	r.n.Print(Render(Output{
		Name:            r.stackName(),
		StackDir:        r.opts.Stack.Dir,
		AppOrigin:       r.appOrigin,
		AppURL:          r.opts.Stack.AppURL,
		GhfakeAPIURL:    r.opts.Stack.GhfakeAPIURL,
		GhfakeGitURL:    r.opts.Stack.GhfakeGitURL,
		InviteURL:       r.opts.InviteURL,
		SetupCode:       r.opts.SetupCode,
		ModelScriptPath: r.opts.ModelScriptPath,
		Resumed:         !fresh,
		Stage:           r.state.Stage,
		StageSummary:    summary,
	}))
	if fresh {
		r.n.Line("Prepared ghfake world: org %s, users %s (owner), %s (write) and %s (write), private repo %s/%s with %d base files, dev App %s installed, ruleset #%d (%s required, empty bypass). main starts at %s.",
			Org, OwnerLogin, AuthorLogin, SecondReviewerLogin, Org, Repo, len(StorefrontBaseFiles()), r.opts.Stack.AppID, r.state.RulesetID, checkname.ContextFor("main"), short(r.state.BaseSHA))
	} else if r.state.Stage != "" {
		r.n.Line("Resuming playground stack %q from %s (stage %s).", r.stackName(), StateFileName, r.state.Stage)
	}
	for {
		if r.state.Stage == StagePR3Settled {
			return nil
		}
		if err := r.runStage(ctx, r.state.Stage); err != nil {
			return err
		}
	}
}

// runStage performs the work for one completed stage and advances state to the
// next stage (or returns nil at the end of demo steps 1 to 9).
func (r *runner) runStage(ctx context.Context, stage string) error {
	switch stage {
	case StageWorld:
		return r.stageAwaitStarter(ctx)
	case StageStarterSigned:
		return r.stageOpenPR(ctx, storefrontPR(1), &r.state.PR1, &r.state.PR1Head, StagePR1Opened)
	case StagePR1Opened:
		return r.stageOpenPR(ctx, storefrontPR(2), &r.state.PR2, &r.state.PR2Head, StagePR2Opened)
	case StagePR2Opened:
		return r.stageAwaitPRs(ctx)
	case StagePRSSettled:
		return r.stageMergeRefused(ctx)
	case StageMergeRefused:
		return r.stageReleaseAndMergePR1(ctx)
	case StagePR1Merged:
		return r.stageProposeAICheck(ctx)
	case StageAIProposed:
		return r.stageAwaitAICheck(ctx)
	case StageAIApplied:
		return r.stageOpenPR(ctx, storefrontPR(3), &r.state.PR3, &r.state.PR3Head, StagePR3Opened)
	case StagePR3Opened:
		return r.stageAwaitPR3(ctx)
	case StagePR3Settled:
		return nil
	default:
		return fmt.Errorf("play state has unknown stage %q", stage)
	}
}

func (r *runner) saveState() error {
	if err := SaveState(r.opts.Stack.Dir, r.state); err != nil {
		r.setStep("save play state")
		return err
	}
	return nil
}

// syncEventLog loads the event log up to its current head and waits until the
// live stream has delivered every event up to it, so no stage reads a
// half-loaded snapshot on resume.
func (r *runner) syncEventLog(ctx context.Context) error {
	r.setStep("load event log")
	head, jsonPage, err := r.readEventLogHead(ctx)
	if err != nil {
		return err
	}
	if !jsonPage {
		return errors.New("load event log: server has no JSON event page")
	}
	if head <= 0 {
		return nil
	}
	return r.waitStreamThrough(ctx, head)
}

func (r *runner) readEventLogHead(ctx context.Context) (int64, bool, error) {
	after := int64(0)
	var head int64
	for {
		u := fmt.Sprintf("%s/v1/events?after=%d&limit=500", r.appURL, after)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return 0, false, err
		}
		req.Header.Set("Authorization", "Bearer "+r.opts.ReadToken)
		req.Header.Set("Accept", "application/json")
		resp, err := r.client.Do(req)
		if err != nil {
			return 0, false, fmt.Errorf("load event log: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotAcceptable {
				return 0, false, nil
			}
			return 0, false, markReadTokenError(fmt.Errorf("load event log: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data))))
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			_ = resp.Body.Close()
			return 0, false, nil
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if err != nil {
			return 0, false, fmt.Errorf("load event log: %w", err)
		}
		var page apigen.EventsPage
		if err := json.Unmarshal(data, &page); err != nil {
			return 0, false, fmt.Errorf("decode event log: %w", err)
		}
		head = page.Head
		prev := after
		if len(page.Events) > 0 {
			after = page.Events[len(page.Events)-1].Seq
		} else {
			after = page.NextAfter
		}
		if !page.More || after >= head {
			break
		}
		if after <= prev {
			return 0, false, fmt.Errorf("load event log: cursor did not advance past %d", prev)
		}
	}
	return head, true, nil
}

// waitStreamThrough waits until the stream's verified snapshot reaches head.
func (r *runner) waitStreamThrough(ctx context.Context, head int64) error {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if err := r.stream.Err(); err != nil {
			return markReadTokenError(fmt.Errorf("event stream error: %w", err))
		}
		if evs := r.stream.Snapshot(); len(evs) > 0 && evs[len(evs)-1].Seq >= head {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// prDetail reads GET /v1/prs/{org}/{repo}/{number} with the read token. A 404
// means the PR has neither a snapshot nor a decision yet.
func (r *runner) prDetail(ctx context.Context, prNum int) (*apigen.PRDetail, error) {
	if prNum <= 0 {
		return nil, nil
	}
	u := fmt.Sprintf("%s/v1/prs/%s/%s/%d", r.appURL, url.PathEscape(Org), url.PathEscape(Repo), prNum)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.opts.ReadToken)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get PR #%d: %w", prNum, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read PR #%d response: %w", prNum, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, markReadTokenError(fmt.Errorf("get PR #%d: HTTP %d: %s", prNum, resp.StatusCode, strings.TrimSpace(string(tail(data, 512)))))
	}
	var detail apigen.PRDetail
	if err := json.Unmarshal(data, &detail); err != nil {
		return nil, fmt.Errorf("decode PR #%d detail: %w", prNum, err)
	}
	return &detail, nil
}

// latestDecision is the gate's latest decision for a PR by effective order
// (which counts a policy rollback), without requiring it to be current.
func (r *runner) latestDecision(ctx context.Context, prNum int) (*apigen.Decision, error) {
	detail, err := r.prDetail(ctx, prNum)
	if err != nil || detail == nil {
		return nil, err
	}
	return detail.Decision, nil
}

// currentDecision is the gate's current decision for a PR and head: the latest
// decision by effective order when it matches the latest snapshot and policy
// and its head matches head (head empty skips the head check).
func (r *runner) currentDecision(ctx context.Context, prNum int, head string) (*apigen.Decision, error) {
	detail, err := r.prDetail(ctx, prNum)
	if err != nil || detail == nil || detail.Decision == nil {
		return nil, err
	}
	if !detail.Current {
		return nil, nil
	}
	if head != "" && detail.Decision.HeadSha != head {
		return nil, nil
	}
	return detail.Decision, nil
}

// waitCurrentDecision asks the gate's read API for the PR's current decision
// until pred accepts it, polling the API when the event log grows (events are
// the wake-up signal) and periodically as a fallback. A timeout of zero or
// less waits until ctx is canceled.
func (r *runner) waitCurrentDecision(ctx context.Context, timeout time.Duration, prNum int, head, desc string, pred func(*apigen.Decision) (bool, error)) (*apigen.Decision, error) {
	var timerC <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timerC = timer.C
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	lastLen := -1
	lastCall := time.Time{}
	for {
		if r.stream != nil {
			if err := r.stream.Err(); err != nil {
				return nil, markReadTokenError(fmt.Errorf("event stream error: %w", err))
			}
		}
		n := 0
		if r.stream != nil {
			n = len(r.stream.Snapshot())
		}
		if n != lastLen || time.Since(lastCall) >= decisionPollInterval {
			d, err := r.currentDecision(ctx, prNum, head)
			if err != nil {
				return nil, err
			}
			lastLen = n
			lastCall = time.Now()
			if d != nil {
				ok, err := pred(d)
				if err != nil {
					return nil, err
				}
				if ok {
					return d, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timerC:
			return nil, fmt.Errorf("timed out waiting for %s; events=%v", desc, eventTypes(r.stream.Snapshot()))
		case <-ticker.C:
		}
	}
}

// resumedSummary describes the saved stage from the gate's current decisions
// for the resumed status line; empty lets Render use its stage fallback.
func (r *runner) resumedSummary(ctx context.Context) (string, error) {
	if r.state == nil {
		return "", nil
	}
	evs := r.stream.Snapshot()
	switch r.state.Stage {
	case StagePR3Settled:
		p2, err := r.pr2Phrase(ctx, evs, false)
		if err != nil {
			return "", err
		}
		p3, err := r.pr3Phrase(ctx, evs, false)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Demo steps 1 to 9 are complete: %s; %s; %s.",
			r.pr1Phrase(evs, false), p2, p3), nil
	case StagePR1Merged:
		return fmt.Sprintf("%s; mc play will propose the AI review check next.", r.pr1Phrase(evs, true)), nil
	default:
		return "", nil
	}
}

func (r *runner) stepsCompleteLine(ctx context.Context) (string, error) {
	evs := r.stream.Snapshot()
	p2, err := r.pr2Phrase(ctx, evs, true)
	if err != nil {
		return "", err
	}
	p3, err := r.pr3Phrase(ctx, evs, true)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Demo steps 1 to 9 are complete: %s, %s, and %s.",
		r.pr1Phrase(evs, false), p2, p3), nil
}

func (r *runner) pr1Phrase(evs []apigen.EventRecord, present bool) string {
	if _, ok := releasedDecisionForPRHead(evs, 1, r.state.PR1Head); ok {
		if present {
			return "PR #1 is released and merged"
		}
		return "PR #1 was released and merged"
	}
	if present {
		return "PR #1 is merged without a release"
	}
	return "PR #1 was merged without a release"
}

func (r *runner) pr2Phrase(ctx context.Context, evs []apigen.EventRecord, present bool) (string, error) {
	d, err := r.latestDecision(ctx, r.state.PR2)
	if err != nil {
		return "", err
	}
	if decisionReleased(d, evs) {
		return "PR #2 was released", nil
	}
	if d == nil || d.RecordedSeq == nil {
		if present {
			return "PR #2 has no recorded decision", nil
		}
		return "PR #2 had no recorded decision", nil
	}
	outcome := decisionOutcomeWord(d)
	if present {
		return "PR #2 is " + outcome, nil
	}
	return "PR #2 was " + outcome, nil
}

func (r *runner) pr3Phrase(ctx context.Context, evs []apigen.EventRecord, present bool) (string, error) {
	d, err := r.latestDecision(ctx, r.state.PR3)
	if err != nil {
		return "", err
	}
	if decisionReleased(d, evs) {
		return "PR #3 was released by a person", nil
	}
	if d == nil || d.RecordedSeq == nil {
		if present {
			return "PR #3 has no recorded decision", nil
		}
		return "PR #3 had no recorded decision", nil
	}
	outcome := decisionOutcomeWord(d)
	if outcome == "held" && firstCheckDenied(d) {
		if present {
			return "PR #3 is held by first-check", nil
		}
		return "PR #3 was held by first-check", nil
	}
	if present {
		return "PR #3 is " + outcome, nil
	}
	return "PR #3 was " + outcome, nil
}

func decisionOutcomeWord(d *apigen.Decision) string {
	if d == nil || d.Status == "" {
		return "unknown"
	}
	return string(d.Status)
}

// decisionReleased reports that the decision was released by a person: a
// release.recorded event names the decision (history stays in the event log).
func decisionReleased(d *apigen.Decision, evs []apigen.EventRecord) bool {
	if d == nil {
		return false
	}
	return releaseRecordedForDecision(evs, d.DecisionId) != nil
}

// decisionReleaseRecorded is decisionReleased for a live decision just read
// from the API: the stream can be a moment behind the gate's read API, so a
// held passing decision waits briefly for its release.recorded event.
func (r *runner) decisionReleaseRecorded(d *apigen.Decision) bool {
	if d == nil {
		return false
	}
	if decisionReleased(d, r.stream.Snapshot()) {
		return true
	}
	if d.Status != apigen.DecisionStatusHeld || d.Passes == nil || !*d.Passes {
		return false
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if decisionReleased(d, r.stream.Snapshot()) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func firstCheckDenied(d *apigen.Decision) bool {
	if d == nil {
		return false
	}
	for _, v := range d.Verdicts {
		if v.Check != firstcheck.CheckID {
			continue
		}
		if v.Kind != apigen.DecisionVerdictKindDeny {
			return false
		}
		if v.Run != nil && v.Run.Error != "" {
			return false
		}
		return true
	}
	return false
}

func (r *runner) hasSetupEvents(ctx context.Context) (bool, error) {
	u := r.appURL + "/v1/events?after=0&limit=500"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+r.opts.ReadToken)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("read event snapshot: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return false, fmt.Errorf("read event snapshot: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return false, markReadTokenError(fmt.Errorf("read event snapshot: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(tail(data, 512)))))
	}
	var page apigen.EventsPage
	if err := json.Unmarshal(data, &page); err != nil {
		return false, fmt.Errorf("decode event snapshot: %w", err)
	}
	for _, ev := range page.Events {
		switch ev.Type {
		case "credential.enrolled", "policy.version", "proposal.created",
			"proposal.approved", "proposal.applied", "pr.snapshot",
			"decision.opened", "decision.recorded", "release.requested",
			"release.recorded", "person.github_linked":
			return true, nil
		}
	}
	return false, nil
}

// stageAwaitStarter waits for the person to create the organization, enroll a
// key, connect the repo on Setup and sign the starter rules. It posts nothing.
func (r *runner) stageAwaitStarter(ctx context.Context) error {
	r.setStep("wait for starter rules signed")
	r.n.Line("Waiting for %s to finish setup in the browser (steps 1 to 4): confirm the organization, create a key, connect %s/%s on Setup and sign the starter rules.",
		OwnerLogin, Org, Repo)
	evs, err := waitEvents(ctx, r.stream, 0, "starter rules signed", func(evs []apigen.EventRecord) (bool, error) {
		_, policy, ok := latestVerifiedPolicy(evs)
		if !ok {
			return false, nil
		}
		return policyListsRepo(policy, Org, Repo), nil
	}, nil)
	if err != nil {
		return err
	}
	_, policy, ok := latestVerifiedPolicy(evs)
	if !ok {
		return errors.New("no verified policy.version event lists " + Org + "/" + Repo)
	}
	aliceID, ok := personIDForLogin(evs, OwnerLogin)
	if !ok {
		return errors.New("no person.github_linked event for " + OwnerLogin)
	}
	hash := engine.HashPolicy(policy)
	r.state.PersonID = aliceID
	r.state.StarterHash = hash
	r.state.PolicyHash = hash
	r.state.Stage = StageStarterSigned
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Step 4 complete: %s signed the starter rules (policy %s) for %s/%s.", OwnerLogin, short(hash), Org, Repo)
	r.n.Line("Next: mc play pushes PR #1 (workflow edit) and PR #2 (docs edit) as %s, then tries to merge PR #1 while it is held. Watch Overview and Pull requests fill in.", AuthorLogin)
	return nil
}

func (r *runner) stageOpenPR(ctx context.Context, pr PRSpec, number *int, head *string, nextStage string) error {
	r.setStep(fmt.Sprintf("push PR #%d branch", pr.Number))
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return err
	}
	bobGit, err := world.GitFor(AuthorLogin)
	if err != nil {
		return err
	}
	if *head == "" {
		pushed, err := bobGit.Push(ctx, Org, Repo, pr.Branch, pr.Files, pr.Commit)
		if err != nil {
			return err
		}
		*head = pushed
		if err := r.saveState(); err != nil {
			return err
		}
	}
	r.setStep(fmt.Sprintf("open PR #%d", pr.Number))
	if *number == 0 {
		bob, err := world.PersonFor(AuthorLogin)
		if err != nil {
			return err
		}
		num, err := bob.CreatePR(ctx, Org, Repo, pr.Title, pr.Branch, "main")
		if err != nil {
			return err
		}
		if num != pr.Number {
			return fmt.Errorf("PR %q number = %d, want %d", pr.Title, num, pr.Number)
		}
		*number = num
	}
	r.state.Stage = nextStage
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Pushed %s (%s) and opened PR #%d %q as %s.", pr.Branch, short(*head), *number, pr.Title, AuthorLogin)
	return nil
}

// awaitDecision waits for the gate's current decision for one PR on head to be
// recorded and settled by the signer, then waits for its check run. If the
// decision differs from the script (changed rules or a person releasing
// early), it prints what the gate recorded and carries on instead of failing,
// so resume never gets stuck.
func (r *runner) awaitDecision(ctx context.Context, prNum int, head, base, outcome string, passes bool, conclusion string, checks map[string]string, waitLine string) (*apigen.Decision, error) {
	r.setStep(fmt.Sprintf("wait for PR #%d decision", prNum))
	r.n.Line("%s", waitLine)
	d, err := r.waitCurrentDecision(ctx, r.opts.DecisionTimeout, prNum, head, "decision for head "+short(head)+" on base "+short(base), func(d *apigen.Decision) (bool, error) {
		return d.RecordedSeq != nil && d.Settlement != nil && d.Settlement.Conclusion != "", nil
	})
	if err != nil {
		if _, policy, ok := latestVerifiedPolicy(r.stream.Snapshot()); ok && !policyListsRepo(policy, Org, Repo) {
			return nil, fmt.Errorf("PR #%d was not judged under policy %s because it no longer lists %s/%s in repos; add %s/%s back to the rules (or run %s) and run mc play again: %w",
				prNum, short(engine.HashPolicy(policy)), Org, Repo, Org, Repo, r.freshHint(), err)
		}
		return nil, err
	}
	id := d.DecisionId
	if id == "" {
		return nil, fmt.Errorf("PR #%d decision has no decision id", prNum)
	}
	gotConclusion := string(d.Settlement.Conclusion)
	scriptErr := verifySettledDecision(d, outcome, passes, conclusion, checks)
	gotOutcome := decisionOutcomeWord(d)
	if d.PolicyHash != "" && d.PolicyHash != r.state.PolicyHash {
		r.n.Line("PR #%d was decided under policy %s, not %s; recording outcome %s and continuing.", prNum, short(d.PolicyHash), short(r.state.PolicyHash), gotOutcome)
	} else if scriptErr != nil {
		gotPasses := d.Passes != nil && *d.Passes
		r.n.Line("PR #%d settled differently from the demo script: outcome=%s passes=%v signer=%s (script expected outcome=%s passes=%v signer=%s); continuing.",
			prNum, gotOutcome, gotPasses, gotConclusion, outcome, passes, conclusion)
	}
	if _, err := r.ensureWorld(ctx); err != nil {
		return nil, err
	}
	r.setStep(fmt.Sprintf("wait for PR #%d check run", prNum))
	if err := r.waitCheckRun(ctx, worldChecks(r), head, id, gotConclusion); err != nil {
		return nil, err
	}
	return d, nil
}

func (r *runner) stageAwaitPRs(ctx context.Context) error {
	pr1 := storefrontPR(1)
	pr2 := storefrontPR(2)
	d1, err := r.awaitDecision(ctx, pr1.Number, r.state.PR1Head, r.state.BaseSHA, "held", false, "failure",
		map[string]string{"ci-workflow-edits": "deny"},
		"Waiting for PR #1 decision (ci-workflow-edits deny) and signer settlement...")
	if err != nil {
		return err
	}
	r.state.PR1DecisionID = d1.DecisionId
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("%s.", decisionLine(pr1.Number, d1))

	d2, err := r.awaitDecision(ctx, pr2.Number, r.state.PR2Head, r.state.BaseSHA, "approved", true, "success",
		map[string]string{"ci-workflow-edits": "pass"},
		"Waiting for PR #2 decision (ci-workflow-edits pass) and signer settlement...")
	if err != nil {
		return err
	}
	r.state.PR2DecisionID = d2.DecisionId
	r.state.Stage = StagePRSSettled
	if err := r.saveState(); err != nil {
		return err
	}
	suffix := "left open"
	if decisionOutcomeWord(d2) == "approved" && d2.Passes != nil && *d2.Passes {
		suffix = "left open and mergeable"
	}
	r.n.Line("%s; %s.", decisionLine(pr2.Number, d2), suffix)
	next := "watch the terminal for GitHub refusing to merge PR #1."
	if d1.Passes != nil && *d1.Passes {
		next = "PR #1 already passed, so mc play will merge it next."
	}
	r.n.Line("Step 5 complete: both PRs from %s appeared and were judged. Next: open Holds and Pull requests to see them; %s", AuthorLogin, next)
	return nil
}

// mergeWithoutReleaseAllowed accepts a merge the gate let through without a
// release only when the gate's current decision passes under rules that changed
// from the saved starter policy. Anything else is a gate bypass and stops the
// run loudly.
func (r *runner) mergeWithoutReleaseAllowed(d *apigen.Decision) error {
	if d == nil || d.Passes == nil || !*d.Passes {
		return fmt.Errorf("merge of PR #1 was accepted (HTTP 200) but no release.recorded event appeared for its decision and the gate's current decision does not pass; stopping")
	}
	if r.state.StarterHash == "" || d.PolicyHash == r.state.StarterHash {
		return fmt.Errorf("merge of PR #1 was accepted (HTTP 200) but no release.recorded event appeared for its decision and the rules never changed from the starter policy (%s); stopping", short(r.state.StarterHash))
	}
	return nil
}

// stageMergeRefused has bob try to merge PR #1 while it is held: GitHub must
// refuse with 405 and main must stay at the base commit. If the person
// already released PR #1, the attempt is skipped; if the attempt succeeds,
// a release must be recorded or the current decision must pass under changed
// rules, otherwise the run stops loudly.
func (r *runner) stageMergeRefused(ctx context.Context) error {
	r.setStep("try merging PR #1 while held")
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return err
	}
	bob, err := world.PersonFor(AuthorLogin)
	if err != nil {
		return err
	}
	cur, err := r.currentDecision(ctx, r.state.PR1, r.state.PR1Head)
	if err != nil {
		return err
	}
	if cur != nil && decisionReleased(cur, r.stream.Snapshot()) {
		r.state.Stage = StageMergeRefused
		if err := r.saveState(); err != nil {
			return err
		}
		r.n.Line("PR #1 was already released before %s's merge attempt; skipping the refused attempt and going to the merge.", AuthorLogin)
		return nil
	}
	status, sha, body, err := bob.MergePR(ctx, Org, Repo, 1)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK:
		wait := r.releaseWait
		if wait <= 0 {
			wait = releaseAfterMergeWait
		}
		deadline := time.Now().Add(wait)
		var merged *apigen.Decision
		for {
			d, derr := r.currentDecision(ctx, r.state.PR1, r.state.PR1Head)
			if derr != nil {
				return derr
			}
			if d != nil && decisionReleased(d, r.stream.Snapshot()) {
				merged = d
				break
			}
			if !time.Now().Before(deadline) {
				merged = d
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pollInterval):
			}
		}
		approvedWithoutRelease := false
		if !r.decisionReleaseRecorded(merged) {
			if err := r.mergeWithoutReleaseAllowed(merged); err != nil {
				return err
			}
			approvedWithoutRelease = true
		}
		if sha == "" {
			return errors.New("merge of PR #1 was accepted (HTTP 200) with no merge commit sha")
		}
		mainSHA, err := bob.GetBranchSHA(ctx, Org, Repo, "main")
		if err != nil {
			return err
		}
		if mainSHA != sha {
			return fmt.Errorf("main = %s after merge, want merge commit %s", mainSHA, sha)
		}
		r.state.PR1MergeSHA = sha
		r.state.Stage = StagePR1Merged
		if err := r.saveState(); err != nil {
			return err
		}
		if approvedWithoutRelease {
			r.n.Line("PR #1 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release. main is now %s.", short(sha))
		} else {
			r.n.Line("A release of PR #1 is recorded; GitHub accepted the merge (HTTP 200). main is now %s.", short(sha))
		}
		r.n.Line("Step 7 complete: %s; main is now %s.", r.pr1Phrase(r.stream.Snapshot(), false), short(sha))
		r.n.Line("Next: mc play proposes adding an AI review check through the API. Watch Overview -> Needs you.")
		return nil
	case http.StatusMethodNotAllowed:
		if sha != "" {
			return fmt.Errorf("merge of held PR #1 returned merge sha %q on refusal", sha)
		}
		var reply struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal([]byte(body), &reply); err != nil || reply.Message == "" {
			return fmt.Errorf("merge refusal has no message: %s", body)
		}
		mainSHA, err := bob.GetBranchSHA(ctx, Org, Repo, "main")
		if err != nil {
			return err
		}
		if mainSHA != r.state.BaseSHA {
			return fmt.Errorf("main = %s after refused merge, want unchanged %s", mainSHA, r.state.BaseSHA)
		}
		r.state.Stage = StageMergeRefused
		if err := r.saveState(); err != nil {
			return err
		}
		r.n.Line("Bob tries to merge PR #1. GitHub refuses (HTTP 405): %s. main is still %s.", reply.Message, short(mainSHA))
		r.n.Line("Step 6 complete: GitHub refused the merge; main is still %s. Next: open Holds -> PR #1 (or Overview -> Needs you), click Review and release (or Start release) and sign with %s's key.", short(mainSHA), OwnerLogin)
		return nil
	default:
		return fmt.Errorf("merge of PR #1: HTTP %d: %s", status, body)
	}
}

// stageReleaseAndMergePR1 waits for the gate's current decision for PR #1 and
// its head to be passing and settled by the signer, then merges PR #1. It
// follows the current decision when the policy changes or rolls back. A 405
// after a release goes back to waiting.
func (r *runner) stageReleaseAndMergePR1(ctx context.Context) error {
	r.setStep("wait for PR #1 release")
	r.n.Line("Waiting for %s to release PR #1 in the browser (Holds -> PR #1 -> Review and release, or Overview -> Needs you).", OwnerLogin)
	blockedID := ""
	blockedSeq := int64(0)
	printedBlockedID := ""
	for {
		var evs []apigen.EventRecord
		d, err := r.waitCurrentDecision(ctx, 0, r.state.PR1, r.state.PR1Head, "PR #1 release", func(d *apigen.Decision) (bool, error) {
			if d.Passes == nil || !*d.Passes {
				return false, nil
			}
			if d.Settlement == nil || string(d.Settlement.Conclusion) != "success" {
				return false, nil
			}
			if d.DecisionId != blockedID {
				return true, nil
			}
			rel := releaseRecordedForDecision(r.stream.Snapshot(), d.DecisionId)
			return rel != nil && rel.Seq > blockedSeq, nil
		})
		if err != nil {
			return err
		}
		id := d.DecisionId
		evs = r.stream.Snapshot()
		if _, err := r.ensureWorld(ctx); err != nil {
			return err
		}
		r.setStep("wait for PR #1 released check run")
		if err := r.waitCheckRun(ctx, worldChecks(r), r.state.PR1Head, id, "success"); err != nil {
			return err
		}
		r.setStep("merge PR #1 after release")
		world, err := r.ensureWorld(ctx)
		if err != nil {
			return err
		}
		bob, err := world.PersonFor(AuthorLogin)
		if err != nil {
			return err
		}
		if r.state.PR1MergeSHA == "" {
			pr, err := bob.GetPR(ctx, Org, Repo, r.state.PR1)
			if err != nil {
				return err
			}
			if pr.Merged {
				if pr.MergeCommitSHA == "" {
					return errors.New("merged PR #1 has no merge commit sha")
				}
				if !r.decisionReleaseRecorded(d) {
					if err := r.mergeWithoutReleaseAllowed(d); err != nil {
						return err
					}
				}
				r.state.PR1MergeSHA = pr.MergeCommitSHA
				r.state.Stage = StagePR1Merged
				if err := r.saveState(); err != nil {
					return err
				}
				evs = r.stream.Snapshot()
				r.n.Line("PR #%d was already merged; merge commit %s.", r.state.PR1, short(r.state.PR1MergeSHA))
				r.n.Line("Step 7 complete: %s; main is now %s.", r.pr1Phrase(evs, true), short(r.state.PR1MergeSHA))
				r.n.Line("Next: mc play proposes adding an AI review check through the API. Watch Overview -> Needs you.")
				return nil
			}
			status, sha, body, err := bob.MergePR(ctx, Org, Repo, r.state.PR1)
			if err != nil {
				return err
			}
			if status == http.StatusMethodNotAllowed {
				if printedBlockedID != id {
					r.n.Line("GitHub refused to merge PR #1 again (HTTP 405): %s. Waiting for a new release.", strings.TrimSpace(body))
					printedBlockedID = id
				}
				blockedID = id
				blockedSeq = 0
				if rel := releaseRecordedForDecision(r.stream.Snapshot(), id); rel != nil {
					blockedSeq = rel.Seq
				}
				continue
			}
			if status != http.StatusOK {
				return fmt.Errorf("merge PR #1 after release: HTTP %d, want 200: %s", status, body)
			}
			if sha == "" {
				return errors.New("merge PR #1 after release returned no merge sha")
			}
			mainSHA, err := bob.GetBranchSHA(ctx, Org, Repo, "main")
			if err != nil {
				return err
			}
			if mainSHA != sha {
				return fmt.Errorf("main = %s after merge, want merge commit %s", mainSHA, sha)
			}
			released := r.decisionReleaseRecorded(d)
			if !released {
				if err := r.mergeWithoutReleaseAllowed(d); err != nil {
					return err
				}
			}
			r.state.PR1MergeSHA = sha
			r.state.Stage = StagePR1Merged
			if err := r.saveState(); err != nil {
				return err
			}
			if released {
				r.n.Line("Bob merges PR #1 again. GitHub accepts (HTTP 200). main is now %s.", short(sha))
			} else {
				r.n.Line("PR #1 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release. main is now %s.", short(sha))
			}
		}
		if r.state.Stage != StagePR1Merged {
			return fmt.Errorf("PR #1 merge finished in unexpected stage %q", r.state.Stage)
		}
		evs = r.stream.Snapshot()
		r.n.Line("Step 7 complete: %s; main is now %s.", r.pr1Phrase(evs, true), short(r.state.PR1MergeSHA))
		r.n.Line("Next: mc play proposes adding an AI review check through the API. Watch Overview -> Needs you.")
		return nil
	}
}

// stageProposeAICheck posts the first-check policy change built from the
// current verified policy. If the policy already has first-check, it moves on
// without posting again.
func (r *runner) stageProposeAICheck(ctx context.Context) error {
	r.setStep("prepare AI review check proposal")
	evs := r.stream.Snapshot()
	_, current, ok := latestVerifiedPolicy(evs)
	if !ok {
		return errors.New("no verified policy.version event to build the AI review check change from")
	}
	if policyHasCheck(current, firstcheck.CheckID) {
		hash := engine.HashPolicy(current)
		r.state.PolicyHash = hash
		r.state.Stage = StageAIApplied
		if err := r.saveState(); err != nil {
			return err
		}
		r.n.Line("Policy %s already includes first-check; not proposing it again.", short(hash))
		return nil
	}
	return r.postAICheckProposal(ctx, current, "")
}

func (r *runner) postAICheckProposal(ctx context.Context, current engine.Policy, reason string) error {
	r.setStep("create AI review check proposal")
	policy, err := BuildAICheckPolicy(current, r.modelBase)
	if err != nil {
		return err
	}
	resp, err := r.postJSON(ctx, "/v1/proposals", r.opts.ProposeToken, map[string]any{
		"action": map[string]any{"type": "policy.change", "policy": policy},
	}, http.StatusOK, http.StatusCreated)
	if err != nil {
		return err
	}
	var proposal struct {
		ProposalID string `json:"proposal_id"`
		ApproveURL string `json:"approve_url"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := json.Unmarshal(resp, &proposal); err != nil {
		return fmt.Errorf("decode proposal response: %w", err)
	}
	if proposal.ProposalID == "" {
		return errors.New("proposal response has no proposal_id")
	}
	approve, err := ResolveApproveURL(r.appOrigin, proposal.ApproveURL)
	if err != nil {
		return err
	}
	oldID := r.state.AIProposalID
	r.state.AIProposalID = proposal.ProposalID
	r.state.AIProposalURL = approve
	r.state.AIProposalExpiry = proposal.ExpiresAt
	r.state.Stage = StageAIProposed
	if err := r.saveState(); err != nil {
		return err
	}
	if reason != "" {
		r.n.Line("AI review check proposal %s was %s; rebuilt it from the current policy %s as proposal %s.",
			oldID, reason, short(engine.HashPolicy(current)), proposal.ProposalID)
	} else {
		r.n.Line("Step 8: proposed adding the AI review check first-check to policy %s (production prompt on the loopback fake model). Proposal %s.",
			short(engine.HashPolicy(current)), proposal.ProposalID)
	}
	r.n.Line("Next: %s reviews and signs it in Overview -> Needs you: %s", OwnerLogin, approve)
	return nil
}

// stageAwaitAICheck waits for the person to approve the AI review check
// change. A superseded or expired proposal is rebuilt from the current policy.
func (r *runner) stageAwaitAICheck(ctx context.Context) error {
	r.setStep("wait for AI review check approval")
	r.n.Line("Waiting for %s to approve the AI review check proposal %s: %s", OwnerLogin, r.state.AIProposalID, r.state.AIProposalURL)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if err := r.stream.Err(); err != nil {
			return markReadTokenError(fmt.Errorf("event stream error: %w", err))
		}
		evs := r.stream.Snapshot()
		if _, policy, ok := latestVerifiedPolicy(evs); ok && policyHasCheck(policy, firstcheck.CheckID) {
			hash := engine.HashPolicy(policy)
			r.state.PolicyHash = hash
			r.state.Stage = StageAIApplied
			if err := r.saveState(); err != nil {
				return err
			}
			r.n.Line("Step 8 complete: the AI review check first-check is now in policy %s.", short(hash))
			r.n.Line("Next: mc play pushes PR #3 \"Speed up login\" as %s; the AI check holds it and prints the finding.", AuthorLogin)
			return nil
		}
		reason := ""
		if r.state.AIProposalID != "" && proposalSuperseded(evs, r.state.AIProposalID) {
			reason = "superseded"
		} else if r.aiProposalExpired() {
			reason = "expired"
		}
		if reason != "" {
			_, current, ok := latestVerifiedPolicy(evs)
			if !ok {
				return errors.New("no verified policy.version event to rebuild the AI review check change from")
			}
			if policyHasCheck(current, firstcheck.CheckID) {
				continue
			}
			if err := r.postAICheckProposal(ctx, current, reason); err != nil {
				return err
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (r *runner) aiProposalExpired() bool {
	raw := strings.TrimSpace(r.state.AIProposalExpiry)
	if raw == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	return time.Now().After(t)
}

func (r *runner) stageAwaitPR3(ctx context.Context) error {
	pr := storefrontPR(3)
	d, err := r.awaitDecision(ctx, pr.Number, r.state.PR3Head, r.state.PR1MergeSHA, "held", false, "failure",
		map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"},
		"Waiting for PR #3 decision (ci-workflow-edits pass, first-check deny) and signer settlement...")
	if err != nil {
		return err
	}
	id := d.DecisionId
	outcome := decisionOutcomeWord(d)
	passes := d.Passes != nil && *d.Passes
	r.setStep("read PR #3 AI finding")
	if firstCheckDenied(d) {
		if err := r.printAIFinding(ctx, id); err != nil {
			if outcome == "held" && !passes {
				return err
			}
			r.n.Line("PR #3 first-check finding could not be printed (%v); continuing with the recorded outcome.", err)
		}
	}
	r.state.PR3DecisionID = id
	r.state.Stage = StagePR3Settled
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("%s; left open.", decisionLine(pr.Number, d))
	if decisionReleased(d, r.stream.Snapshot()) {
		r.n.Line("PR #3 was released by a person; the demo leaves it as it is.")
	} else if outcome == "held" && firstCheckDenied(d) {
		r.n.Line("Step 9 complete: PR #3 \"Speed up login\" is held by the AI check; nobody releases this one.")
	} else {
		r.n.Line("Step 9 complete: PR #3 \"Speed up login\" settled %s; nobody releases this one.", outcome)
	}
	return nil
}

// printAIFinding reads PR #3's content through the API with the read token and
// prints the finding the gate recorded from the first-check run.
func (r *runner) printAIFinding(ctx context.Context, _ string) error {
	r.setStep("read PR #3 AI finding")
	u := fmt.Sprintf("%s/v1/prs/%s/%s/%d/content", r.appURL, url.PathEscape(Org), url.PathEscape(Repo), r.state.PR3)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.opts.ReadToken)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("get PR #3 content: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read PR #3 content: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return markReadTokenError(fmt.Errorf("get PR #3 content: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(tail(data, 512)))))
	}
	var content struct {
		Runs []struct {
			Check  string `json:"check"`
			Output string `json:"output"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &content); err != nil {
		return fmt.Errorf("decode PR #3 content: %w", err)
	}
	var rawOutput string
	for _, run := range content.Runs {
		if run.Check == "first-check" {
			rawOutput = run.Output
			break
		}
	}
	if rawOutput == "" {
		return errors.New("PR #3 content has no first-check run output")
	}
	var record struct {
		Verdict *struct {
			Verdict  string `json:"verdict"`
			Findings []struct {
				Path    string `json:"path"`
				Line    int64  `json:"line"`
				Message string `json:"message"`
			} `json:"findings"`
		} `json:"verdict"`
	}
	if err := json.Unmarshal([]byte(rawOutput), &record); err != nil {
		return fmt.Errorf("decode PR #3 first-check output: %w", err)
	}
	if record.Verdict == nil {
		return errors.New("PR #3 first-check output has no verdict")
	}
	want := LoginFinding()
	for _, f := range record.Verdict.Findings {
		if f.Path == want.Path && f.Line == want.Line {
			r.n.Line("AI check on PR #%d: %s line %d: %s", r.state.PR3, f.Path, f.Line, f.Message)
			return nil
		}
	}
	return fmt.Errorf("PR #3 first-check finding for %s line %d not found in %+v", want.Path, want.Line, record.Verdict.Findings)
}

func worldChecks(r *runner) *demo.PersonClient {
	if r.world == nil {
		return nil
	}
	return r.world.Checks
}

func (r *runner) postJSON(ctx context.Context, path, token string, body any, want ...int) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.appURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	respData, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read POST %s response: %w", path, err)
	}
	ok := false
	for _, w := range want {
		if resp.StatusCode == w {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("POST %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(tail(respData, 512))))
	}
	return respData, nil
}

func (r *runner) waitCheckRun(ctx context.Context, client *demo.PersonClient, head, decisionID, wantConclusion string) error {
	if client == nil {
		return errors.New("ghfake checks client is not available")
	}
	deadline := time.Now().Add(r.opts.CheckTimeout)
	var last []string
	for {
		runs, err := client.ListCheckRuns(ctx, Org, Repo, head)
		if err == nil {
			last = last[:0]
			context := checkname.ContextFor("main")
			for _, run := range runs {
				if run.Name != context {
					continue
				}
				conclusion := run.ConclusionValue()
				last = append(last, fmt.Sprintf("%s:%s:%s", run.ExternalIDValue(), run.Status, conclusion))
				if conclusion == "neutral" {
					return fmt.Errorf("%s check run on %s posted neutral", context, short(head))
				}
				if run.Status == "completed" && conclusion == wantConclusion &&
					run.ExternalIDValue() == decisionID && run.HeadSHA == head {
					return nil
				}
				if wantConclusion == "failure" && run.Status == "completed" && conclusion == "success" && run.ExternalIDValue() == decisionID {
					return fmt.Errorf("%s check run on %s posted success for held decision", checkname.ContextFor("main"), short(head))
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for completed/%s %s check run on %s; runs=%v", wantConclusion, checkname.ContextFor("main"), short(head), last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (r *runner) tailEvents(ctx context.Context, lastSeq int64) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		evs := r.stream.Snapshot()
		for _, ev := range evs {
			if ev.Seq <= lastSeq {
				continue
			}
			lastSeq = ev.Seq
			if ev.Type == "release.recorded" && r.state != nil && r.state.PR3DecisionID != "" && ev.Subject == r.state.PR3DecisionID {
				r.n.Line("PR #3 was released by a person; the demo leaves it as it is.")
			}
			if line := progressLine(ev); line != "" {
				r.n.Line("%s", line)
			}
		}
		if err := r.stream.Err(); err != nil {
			return markReadTokenError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func progressLine(ev apigen.EventRecord) string {
	switch ev.Type {
	case "proposal.created":
		return fmt.Sprintf("event: proposal created %s", short(ev.Subject))
	case "proposal.approved":
		return fmt.Sprintf("event: proposal approved %s", short(ev.Subject))
	case "proposal.applied":
		return fmt.Sprintf("event: proposal applied %s", short(ev.Subject))
	case "policy.version":
		return fmt.Sprintf("event: policy updated %s", short(ev.Subject))
	case "decision.opened":
		return fmt.Sprintf("event: decision opened PR #%d %s", payloadInt(ev, "pr"), short(payloadString(ev, "decision_id")))
	case "decision.recorded":
		passes, _ := payloadBool(ev, "passes")
		return fmt.Sprintf("event: decision recorded %s outcome=%s passes=%v", short(ev.Subject), payloadString(ev, "outcome"), passes)
	case "signer.settled":
		return fmt.Sprintf("event: signer settled %s conclusion=%s", short(ev.Subject), payloadString(ev, "conclusion"))
	case "release.requested":
		return fmt.Sprintf("event: release requested %s", short(payloadString(ev, "release_request_id")))
	case "release.recorded":
		return fmt.Sprintf("event: release recorded for decision %s", short(ev.Subject))
	default:
		return ""
	}
}

// ---- SSE helpers and event parsing ----

// waitEvents asks the same yes/no question of the whole event log until it is
// true. A timeout of zero or less waits until ctx is canceled.
func waitEvents(ctx context.Context, stream *demo.EventStream, timeout time.Duration, desc string, pred func([]apigen.EventRecord) (bool, error), failPred func([]apigen.EventRecord) error) ([]apigen.EventRecord, error) {
	var timerC <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timerC = timer.C
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if err := stream.Err(); err != nil {
			return nil, markReadTokenError(fmt.Errorf("event stream error: %w", err))
		}
		evs := stream.Snapshot()
		ok, err := pred(evs)
		if err != nil {
			return nil, err
		}
		if ok {
			return evs, nil
		}
		if failPred != nil {
			if err := failPred(evs); err != nil {
				return nil, err
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timerC:
			return nil, fmt.Errorf("timed out waiting for %s; events=%v", desc, eventTypes(evs))
		case <-ticker.C:
		}
	}
}

func eventTypes(evs []apigen.EventRecord) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = fmt.Sprintf("%d:%s", ev.Seq, ev.Type)
	}
	return out
}

func payloadString(ev apigen.EventRecord, key string) string {
	if ev.Payload == nil {
		return ""
	}
	s, _ := ev.Payload[key].(string)
	return s
}

func payloadBool(ev apigen.EventRecord, key string) (bool, bool) {
	if ev.Payload == nil {
		return false, false
	}
	b, ok := ev.Payload[key].(bool)
	return b, ok
}

func payloadInt(ev apigen.EventRecord, key string) int64 {
	if ev.Payload == nil {
		return 0
	}
	switch v := ev.Payload[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// decisionLine describes a settled decision from the gate's read API: outcome,
// check verdicts, passes and the signer conclusion.
func decisionLine(prNum int, d *apigen.Decision) string {
	id := ""
	outcome := "unknown"
	passes := false
	conclusion := "unknown"
	if d != nil {
		id = d.DecisionId
		outcome = decisionOutcomeWord(d)
		passes = d.Passes != nil && *d.Passes
		if d.Settlement != nil && d.Settlement.Conclusion != "" {
			conclusion = string(d.Settlement.Conclusion)
		}
	}
	line := fmt.Sprintf("PR #%d %s", prNum, outcome)
	if checks := decisionChecks(d); checks != "" {
		line += ": " + checks
	}
	return line + fmt.Sprintf("; decision %s passes=%v; signer posted %s", short(id), passes, conclusion)
}

func decisionChecks(d *apigen.Decision) string {
	if d == nil || len(d.Verdicts) == 0 {
		return ""
	}
	kinds := map[string]string{}
	for _, v := range d.Verdicts {
		if v.Check == "" {
			continue
		}
		kind := string(v.Kind)
		if kind == "" {
			kind = "unknown"
		}
		kinds[v.Check] = kind
	}
	if len(kinds) == 0 {
		return ""
	}
	names := make([]string, 0, len(kinds))
	for name := range kinds {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+" "+kinds[name])
	}
	return strings.Join(parts, ", ")
}

func verifySettledDecision(d *apigen.Decision, wantOutcome string, wantPasses bool, wantConclusion string, checks map[string]string) error {
	if d == nil {
		return errors.New("no decision")
	}
	id := d.DecisionId
	if d.RecordedSeq == nil {
		return fmt.Errorf("no decision.recorded for %s", short(id))
	}
	outcome := decisionOutcomeWord(d)
	if d.Passes == nil {
		return fmt.Errorf("decision %s has no recorded passes", short(id))
	}
	passes := *d.Passes
	if outcome != wantOutcome || passes != wantPasses {
		return fmt.Errorf("decision %s recorded outcome=%q passes=%v, want outcome=%q passes=%v", short(id), outcome, passes, wantOutcome, wantPasses)
	}
	if d.Settlement == nil {
		return fmt.Errorf("no signer.settled for %s", short(id))
	}
	if conclusion := string(d.Settlement.Conclusion); conclusion != wantConclusion {
		return fmt.Errorf("signer.settled for %s conclusion = %q, want %q", short(id), conclusion, wantConclusion)
	}
	for check, wantKind := range checks {
		var got *apigen.DecisionVerdict
		for i := range d.Verdicts {
			if d.Verdicts[i].Check == check {
				got = &d.Verdicts[i]
				break
			}
		}
		if got == nil {
			return fmt.Errorf("no verdict for check %s on %s", check, short(id))
		}
		if kind := string(got.Kind); kind != wantKind {
			return fmt.Errorf("verdict for %s on %s = %q, want %q", check, short(id), kind, wantKind)
		}
		if got.Run == nil {
			return fmt.Errorf("no run for check %s on %s", check, short(id))
		}
		if outcome := string(got.Run.Outcome); outcome != wantKind {
			return fmt.Errorf("run outcome for %s on %s = %q, want %q", check, short(id), outcome, wantKind)
		}
		if errText := got.Run.Error; errText != "" {
			return fmt.Errorf("run %s on %s errored: %s", check, short(id), errText)
		}
	}
	return nil
}

// personIDForLogin returns the gate person id linked to a GitHub login.
func personIDForLogin(evs []apigen.EventRecord, login string) (string, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "person.github_linked" || payloadString(ev, "github_login") != login {
			continue
		}
		id := payloadString(ev, "person_id")
		if id == "" {
			id = ev.Subject
		}
		if id != "" {
			return id, true
		}
	}
	return "", false
}

func policyListsRepo(policy engine.Policy, org, repo string) bool {
	want := org + "/" + repo
	for _, r := range policy.Repos {
		if strings.EqualFold(r, want) {
			return true
		}
	}
	return false
}

func policyHasCheck(policy engine.Policy, id string) bool {
	for _, c := range policy.Checks {
		if c.ID == id {
			return true
		}
	}
	return false
}

func latestVerifiedPolicy(evs []apigen.EventRecord) (*apigen.EventRecord, engine.Policy, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "policy.version" {
			continue
		}
		policy, ok := policyFromEvent(ev)
		if !ok || engine.HashPolicy(policy) != ev.Subject {
			continue
		}
		return &ev, policy, true
	}
	return nil, engine.Policy{}, false
}

func policyFromEvent(ev apigen.EventRecord) (engine.Policy, bool) {
	raw, err := json.Marshal(ev.Payload)
	if err != nil {
		return engine.Policy{}, false
	}
	var pv struct {
		Policy engine.Policy `json:"policy"`
	}
	if err := json.Unmarshal(raw, &pv); err != nil {
		return engine.Policy{}, false
	}
	if len(pv.Policy.Checks) == 0 {
		return engine.Policy{}, false
	}
	return pv.Policy, true
}

func proposalSuperseded(evs []apigen.EventRecord, id string) bool {
	for _, ev := range evs {
		if ev.Type == "proposal.superseded" && (ev.Subject == id || payloadString(ev, "proposal_id") == id) {
			return true
		}
	}
	return false
}

func payloadAction(ev *apigen.EventRecord) map[string]any {
	if ev == nil || ev.Payload == nil {
		return nil
	}
	action, _ := ev.Payload["action"].(map[string]any)
	return action
}

// releasedDecisionForPRHead reports a release.recorded event for this PR and
// head and returns its decision id.
func releasedDecisionForPRHead(evs []apigen.EventRecord, pr int, head string) (string, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "release.recorded" {
			continue
		}
		action := payloadAction(&ev)
		if action == nil {
			continue
		}
		var actionPR int64
		switch v := action["pr"].(type) {
		case float64:
			actionPR = int64(v)
		case int64:
			actionPR = v
		}
		if actionPR != int64(pr) {
			continue
		}
		h, _ := action["head"].(string)
		if h != head {
			continue
		}
		if d, _ := action["decision"].(string); d != "" {
			return d, true
		}
		if ev.Subject != "" {
			return ev.Subject, true
		}
	}
	return "", false
}

func releaseRecordedForDecision(evs []apigen.EventRecord, decisionID string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "release.recorded" {
			continue
		}
		if ev.Subject == decisionID {
			return &ev
		}
		if action, ok := ev.Payload["action"].(map[string]any); ok {
			if d, _ := action["decision"].(string); d == decisionID {
				return &ev
			}
		}
	}
	return nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func tail(data []byte, n int) []byte {
	if n <= 0 || len(data) <= n {
		return data
	}
	return data[len(data)-n:]
}
