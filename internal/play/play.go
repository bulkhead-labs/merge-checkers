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
	pollInterval           = 50 * time.Millisecond
	// wakeFallback re-asks the gate or GitHub when no event has arrived; new
	// events are the normal wake-up.
	wakeFallback = 5 * time.Second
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
	// Taken before the completion line, so an event that arrives while it is
	// built is still printed.
	last := r.lastSeq()
	if r.state != nil && r.state.Stage == StagePR4Merged {
		line, err := r.closingLine(ctx, true)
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
		opts:      opts,
		secrets:   secrets,
		stdout:    opts.Stdout,
		stderr:    opts.Stderr,
		n:         NewNarrator(opts.Stdout),
		appOrigin: origin,
		appURL:    strings.TrimRight(opts.Stack.AppURL, "/"),
		client:    &http.Client{Timeout: 20 * time.Second},
		step:      "prepare",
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
	// Load the whole event log up to its current head before anything reads it,
	// so a resumed stream never starts with a half-loaded snapshot.
	r.setStep("load event log")
	if err := r.syncEventLog(ctx); err != nil {
		return err
	}
	r.setStep("load play state")
	state, err := LoadState(r.opts.Stack.Dir)
	fresh := false
	switch {
	case errors.Is(err, ErrNoState):
		if hasSetupEvents(r.stream.Snapshot()) {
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
		if r.state.Stage == StagePR4Merged {
			return nil
		}
		if err := r.runStage(ctx, r.state.Stage); err != nil {
			return err
		}
	}
}

// runStage performs the work for one completed stage and advances state to the
// next stage (or returns nil at the end of demo steps 1 to 11).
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
		return r.stageAwaitCarol(ctx)
	case StageCarolReady:
		return r.stageOpenPR(ctx, storefrontPR(4), &r.state.PR4, &r.state.PR4Head, StagePR4Opened)
	case StagePR4Opened:
		return r.stageAwaitPR4(ctx)
	case StagePR4Settled:
		return r.stageReleaseAndMergePR4(ctx)
	case StagePR4Merged:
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

// syncEventLog waits until the stream holds every event the gate has recorded
// so far. Call it before reading history or the latest policy from the stream,
// which the server refreshes only about once a second.
func (r *runner) syncEventLog(ctx context.Context) error {
	data, err := r.getJSON(ctx, "/v1/events?after=0&limit=1")
	if err != nil {
		return fmt.Errorf("load event log: %w", err)
	}
	var page apigen.EventsPage
	if err := json.Unmarshal(data, &page); err != nil {
		return fmt.Errorf("decode event log: %w", err)
	}
	return r.waitStreamThrough(ctx, page.Head)
}

// waitStreamThrough waits until the stream has delivered event seq. The
// timeout only reports a broken stream; it never decides an outcome.
func (r *runner) waitStreamThrough(ctx context.Context, seq int64) error {
	_, err := r.stream.Wait(ctx, r.opts.DecisionTimeout, fmt.Sprintf("event %d on the event stream", seq), func(evs []apigen.EventRecord) bool {
		return lastSeq(evs) >= seq
	})
	return markReadTokenError(err)
}

func (r *runner) lastSeq() int64 { return lastSeq(r.stream.Snapshot()) }

func lastSeq(evs []apigen.EventRecord) int64 {
	if len(evs) == 0 {
		return 0
	}
	return evs[len(evs)-1].Seq
}

// errNotFound is getJSON's answer to HTTP 404.
var errNotFound = errors.New("not found")

// getJSON reads one gate API path with the read token.
func (r *runner) getJSON(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.appURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.opts.ReadToken)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read GET %s response: %w", path, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("GET %s: %w", path, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, markReadTokenError(fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(tail(data, 512)))))
	}
	return data, nil
}

// getJSONInto reads one gate API path into out.
func (r *runner) getJSONInto(ctx context.Context, path string, out any) error {
	data, err := r.getJSON(ctx, path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode GET %s response: %w", path, err)
	}
	return nil
}

// prDetail asks the gate about one PR: its latest decision by effective order
// (which counts a policy rollback) and whether that decision is current. Nil
// means the gate has not seen the PR yet.
//
// The read API is ahead of the event stream, so prDetail returns only once the
// stream has reached the decision's newest event. Callers can then compare the
// answer with stream events: a release is always recorded before the
// decision.recorded that makes its decision pass.
func (r *runner) prDetail(ctx context.Context, prNum int) (*apigen.PRDetail, error) {
	data, err := r.getJSON(ctx, fmt.Sprintf("/v1/prs/%s/%s/%d", url.PathEscape(Org), url.PathEscape(Repo), prNum))
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var detail apigen.PRDetail
	if err := json.Unmarshal(data, &detail); err != nil {
		return nil, fmt.Errorf("decode PR #%d detail: %w", prNum, err)
	}
	if d := detail.Decision; d != nil {
		seq := d.OpenedSeq
		if d.RecordedSeq != nil {
			seq = max(seq, *d.RecordedSeq)
		}
		if d.Settlement != nil {
			seq = max(seq, d.Settlement.Seq)
		}
		if err := r.waitStreamThrough(ctx, seq); err != nil {
			return nil, err
		}
	}
	return &detail, nil
}

// currentDecision is the gate's decision for a PR head under the latest
// snapshot and policy, or nil while the gate has none.
func (r *runner) currentDecision(ctx context.Context, prNum int, head string) (*apigen.Decision, error) {
	detail, err := r.prDetail(ctx, prNum)
	if err != nil || detail == nil || !detail.Current || detail.Decision == nil || detail.Decision.HeadSha != head {
		return nil, err
	}
	return detail.Decision, nil
}

func decisionPasses(d *apigen.Decision) bool { return d.Passes != nil && *d.Passes }

// decisionSettled reports that the signer posted the decision's latest
// recorded result. Right after a release the decision already passes while its
// settlement is still the older failure; that is not settled.
func decisionSettled(d *apigen.Decision) bool {
	return d.RecordedSeq != nil && d.Settlement != nil && d.Settlement.Seq > *d.RecordedSeq &&
		(d.Settlement.Conclusion == "success") == decisionPasses(d)
}

// waitDecision waits until the gate's current decision for a PR head is
// settled, accept takes it, and GitHub shows its check run. It asks the gate
// again after every new event, so a decision that is released or replaced
// while waiting is followed. timeout bounds the wait for the decision (zero
// waits for a person); the check run always has DecisionTimeout, which covers
// the gate's one-minute sweep that posts it again after a policy rollback.
func (r *runner) waitDecision(ctx context.Context, timeout time.Duration, prNum int, head string, accept func(*apigen.Decision) bool) (*apigen.Decision, error) {
	return r.waitDecisionWatch(ctx, timeout, prNum, head, accept, nil)
}

// waitDecisionWatch is waitDecision with onAsk called before each fresh ask
// of the gate, so a caller can refresh something else on a person's behalf.
func (r *runner) waitDecisionWatch(ctx context.Context, timeout time.Duration, prNum int, head string, accept func(*apigen.Decision) bool, onAsk func(context.Context) error) (*apigen.Decision, error) {
	start := time.Now()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	var d *apigen.Decision
	var asked, accepted time.Time
	seen, key := int64(-1), ""
	for {
		if err := r.stream.Err(); err != nil {
			return nil, markReadTokenError(fmt.Errorf("event stream error: %w", err))
		}
		if last := r.lastSeq(); last != seen || time.Since(asked) >= wakeFallback {
			seen, asked = last, time.Now()
			if onAsk != nil {
				if err := onAsk(ctx); err != nil {
					return nil, err
				}
			}
			var err error
			if d, err = r.currentDecision(ctx, prNum, head); err != nil {
				return nil, err
			}
			if d != nil && !(decisionSettled(d) && accept(d)) {
				d = nil
			}
		}
		if d == nil {
			key = ""
			if timeout > 0 && time.Since(start) > timeout {
				return nil, fmt.Errorf("timed out waiting for a settled decision for PR #%d head %s; events=%v", prNum, short(head), eventTypes(r.stream.Snapshot()))
			}
		} else {
			conclusion := string(d.Settlement.Conclusion)
			run, err := r.newestCheckRun(ctx, head, "")
			if err == nil && run.ExternalIDValue() == d.DecisionId && run.ConclusionValue() == conclusion {
				return d, nil
			}
			if k := d.DecisionId + conclusion; k != key {
				key, accepted = k, time.Now()
			}
			if time.Since(accepted) > r.opts.DecisionTimeout {
				return nil, fmt.Errorf("timed out waiting for the %s check run of decision %s on %s; newest is %s:%s (%v)",
					conclusion, short(d.DecisionId), short(head), short(run.ExternalIDValue()), run.ConclusionValue(), err)
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// newestCheckRun returns the newest completed required check run on head, with
// the given conclusion unless it is empty. GitHub judges a merge by the newest
// one; older runs stay listed. The zero value means there is none.
func (r *runner) newestCheckRun(ctx context.Context, head, conclusion string) (demo.CheckRun, error) {
	var newest demo.CheckRun
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return newest, err
	}
	runs, err := world.Checks.ListCheckRuns(ctx, Org, Repo, head)
	if err != nil {
		return newest, err
	}
	for _, run := range runs {
		if run.Name == checkname.ContextFor("main") && run.Status == "completed" && run.ID > newest.ID &&
			(conclusion == "" || run.ConclusionValue() == conclusion) {
			newest = run
		}
	}
	return newest, nil
}

// resumedSummary describes the saved stage from the gate's current decisions
// for the resumed status line; empty lets Render use its stage fallback.
func (r *runner) resumedSummary(ctx context.Context) (string, error) {
	switch r.state.Stage {
	case StagePR4Merged:
		return r.closingLine(ctx, false)
	case StagePR3Settled:
		return r.steps9CompleteLine(ctx, false)
	case StagePR1Merged:
		return fmt.Sprintf("%s; mc play will propose the AI review check next.", pr1Phrase(r.pr1Released(), true)), nil
	default:
		return "", nil
	}
}

func (r *runner) steps9CompleteLine(ctx context.Context, present bool) (string, error) {
	p2, err := r.prPhrase(ctx, r.state.PR2, present)
	if err != nil {
		return "", err
	}
	p3, err := r.prPhrase(ctx, r.state.PR3, present)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Demo steps 1 to 9 are complete: %s; %s; %s.", pr1Phrase(r.pr1Released(), false), p2, p3), nil
}

// closingLine ends demo steps 1 to 11 and points at step 12, which mc play
// cannot see in the browser and so never claims as done.
func (r *runner) closingLine(ctx context.Context, present bool) (string, error) {
	p2, err := r.prPhrase(ctx, r.state.PR2, present)
	if err != nil {
		return "", err
	}
	p3, err := r.prPhrase(ctx, r.state.PR3, present)
	if err != nil {
		return "", err
	}
	p4, err := r.pr4Phrase(ctx, false)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Demo steps 1 to 11 are complete: %s; %s; %s; %s.\nStep 12: open Audit to read the whole log in words.",
		pr1Phrase(r.pr1Released(), false), p2, p3, p4), nil
}

func toBe(present bool) string {
	if present {
		return "is"
	}
	return "was"
}

func (r *runner) pr1Released() bool {
	return r.mergedReleased(r.state.PR1MergeReleased, 1, r.state.PR1Head, r.state.PR1DecisionID)
}

// mergedReleased answers whether a merged PR was released by a person. The
// merge stages save that answer in the state file; an older state file
// without it counts only a decision with a passing decision.recorded at or
// after a release.recorded.
func (r *runner) mergedReleased(saved *bool, pr int, head, decisionID string) bool {
	if saved != nil {
		return *saved
	}
	evs := r.stream.Snapshot()
	if decisionID != "" {
		return decisionReleased(evs, decisionID)
	}
	id, ok := releasedDecisionForPRHead(evs, pr, head)
	return ok && decisionReleased(evs, id)
}

func pr1Phrase(released, present bool) string {
	if released {
		return "PR #1 " + toBe(present) + " released and merged"
	}
	return "PR #1 " + toBe(present) + " merged without a release"
}

// pr4Phrase describes merged PR #4 from the merge fact, like pr1Phrase: the
// gate never judges a merged PR again, so a later rule change cannot make it
// "waiting for a new decision".
func (r *runner) pr4Phrase(ctx context.Context, present bool) (string, error) {
	// The read API can be ahead of the event stream; wait for PR #4's newest
	// decision events before reading release events, as prPhrase does.
	if _, err := r.prDetail(ctx, r.state.PR4); err != nil {
		return "", err
	}
	return pr4MergedPhrase(r.pr4Released(), present), nil
}

func (r *runner) pr4Released() bool {
	return r.mergedReleased(r.state.PR4MergeReleased, r.state.PR4, r.state.PR4Head, r.state.PR4DecisionID)
}

func pr4MergedPhrase(released, present bool) string {
	if released {
		return "PR #4 " + toBe(present) + " released and merged"
	}
	return "PR #4 " + toBe(present) + " merged without a release"
}

// prPhrase describes an open PR by the gate's latest decision for it.
func (r *runner) prPhrase(ctx context.Context, prNum int, present bool) (string, error) {
	pr := fmt.Sprintf("PR #%d ", prNum)
	detail, err := r.prDetail(ctx, prNum)
	if err != nil {
		return "", err
	}
	if detail == nil || detail.Decision == nil || detail.Decision.RecordedSeq == nil {
		return pr + "is waiting for a new decision", nil
	}
	d := detail.Decision
	outcome := string(d.Status)
	if decisionReleased(r.stream.Snapshot(), d.DecisionId) {
		outcome = "released by a person"
	} else if outcome == "held" && firstCheckDenied(d) {
		outcome = "held by first-check"
	}
	if !detail.Current {
		return pr + "was " + outcome + " and is waiting for a new decision", nil
	}
	return pr + toBe(present) + " " + outcome, nil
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

func hasSetupEvents(evs []apigen.EventRecord) bool {
	for _, ev := range evs {
		switch ev.Type {
		case "credential.enrolled", "policy.version", "proposal.created",
			"proposal.approved", "proposal.applied", "pr.snapshot",
			"decision.opened", "decision.recorded", "release.requested",
			"release.recorded", "person.github_linked":
			return true
		}
	}
	return false
}

// stageAwaitStarter waits for the person to create the organization, enroll a
// key, connect the repo on Setup and sign the starter rules. It posts nothing.
func (r *runner) stageAwaitStarter(ctx context.Context) error {
	r.setStep("wait for starter rules signed")
	r.n.Line("Waiting for %s to finish setup in the browser (steps 1 to 4): confirm the organization, create a key, connect %s/%s on Setup and sign the starter rules.",
		OwnerLogin, Org, Repo)
	evs, err := waitEvents(ctx, r.stream, 0, func(evs []apigen.EventRecord) bool {
		_, policy, ok := latestVerifiedPolicy(evs)
		return ok && policyListsRepo(policy, Org, Repo)
	})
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
	bob, err := world.PersonFor(AuthorLogin)
	if err != nil {
		return err
	}
	// mc play may have been stopped after GitHub accepted a push or a new PR
	// but before the state was saved, so look for them on GitHub first.
	pushed, opened := false, false
	if *head == "" {
		sha, err := bob.GetBranchSHA(ctx, Org, Repo, pr.Branch)
		if err != nil {
			bobGit, err := world.GitFor(AuthorLogin)
			if err != nil {
				return err
			}
			if sha, err = bobGit.Push(ctx, Org, Repo, pr.Branch, pr.Files, pr.Commit); err != nil {
				return err
			}
			pushed = true
		}
		*head = sha
		if err := r.saveState(); err != nil {
			return err
		}
	}
	r.setStep(fmt.Sprintf("open PR #%d", pr.Number))
	if *number == 0 {
		if _, err := bob.GetPR(ctx, Org, Repo, pr.Number); err != nil {
			num, err := bob.CreatePR(ctx, Org, Repo, pr.Title, pr.Branch, "main")
			if err != nil {
				return err
			}
			if num != pr.Number {
				return fmt.Errorf("PR %q number = %d, want %d", pr.Title, num, pr.Number)
			}
			opened = true
		}
		*number = pr.Number
	}
	r.state.Stage = nextStage
	if err := r.saveState(); err != nil {
		return err
	}
	switch {
	case pushed && opened:
		r.n.Line("Pushed %s (%s) and opened PR #%d %q as %s.", pr.Branch, short(*head), *number, pr.Title, AuthorLogin)
	case opened:
		r.n.Line("Branch %s is already at %s; opened PR #%d %q as %s.", pr.Branch, short(*head), *number, pr.Title, AuthorLogin)
	case pushed:
		r.n.Line("Pushed %s (%s); PR #%d %q is already open as %s.", pr.Branch, short(*head), *number, pr.Title, AuthorLogin)
	default:
		r.n.Line("PR #%d %q is already open at %s as %s.", *number, pr.Title, short(*head), AuthorLogin)
	}
	return nil
}

// awaitDecision waits for the gate's settled decision for one PR and its check
// run. If the decision differs from the script (changed rules or a person
// releasing early), it prints what the gate recorded and carries on instead of
// failing, so resume never gets stuck.
func (r *runner) awaitDecision(ctx context.Context, prNum int, head, outcome string, passes bool, conclusion string, checks map[string]string, waitLine string) (*apigen.Decision, error) {
	r.setStep(fmt.Sprintf("wait for PR #%d decision", prNum))
	r.n.Line("%s", waitLine)
	d, err := r.waitDecision(ctx, r.opts.DecisionTimeout, prNum, head, func(*apigen.Decision) bool { return true })
	if err != nil {
		if _, policy, ok := latestVerifiedPolicy(r.stream.Snapshot()); ok && !policyListsRepo(policy, Org, Repo) {
			return nil, fmt.Errorf("PR #%d was not judged under policy %s because it no longer lists %s/%s in repos; add %s/%s back to the rules (or run %s) and run mc play again: %w",
				prNum, short(engine.HashPolicy(policy)), Org, Repo, Org, Repo, r.freshHint(), err)
		}
		return nil, err
	}
	if d.PolicyHash != r.state.PolicyHash {
		r.n.Line("PR #%d was decided under policy %s, not %s; recording outcome %s and continuing.", prNum, short(d.PolicyHash), short(r.state.PolicyHash), d.Status)
	} else if verifySettledDecision(d, outcome, passes, conclusion, checks) != nil {
		r.n.Line("PR #%d settled differently from the demo script: outcome=%s passes=%v signer=%s (script expected outcome=%s passes=%v signer=%s); continuing.",
			prNum, d.Status, decisionPasses(d), d.Settlement.Conclusion, outcome, passes, conclusion)
	}
	return d, nil
}

func (r *runner) stageAwaitPRs(ctx context.Context) error {
	pr1 := storefrontPR(1)
	pr2 := storefrontPR(2)
	d1, err := r.awaitDecision(ctx, pr1.Number, r.state.PR1Head, "held", false, "failure",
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

	d2, err := r.awaitDecision(ctx, pr2.Number, r.state.PR2Head, "approved", true, "success",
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
	if d2.Status == "approved" && decisionPasses(d2) {
		suffix = "left open and mergeable"
	}
	r.n.Line("%s; %s.", decisionLine(pr2.Number, d2), suffix)
	next := "watch the terminal for GitHub refusing to merge PR #1."
	if decisionPasses(d1) {
		next = "PR #1 already passed, so mc play will merge it next."
	}
	r.n.Line("Step 5 complete: both PRs from %s appeared and were judged. Next: open Holds and Pull requests to see them; %s", AuthorLogin, next)
	return nil
}

// mergeReleased reports whether a merged PR was released by a person, the
// release.recorded events that did so, or an error if the gate never allowed
// the merge. The decision is the one named by the newest successful check run,
// which is what GitHub accepted; rules changed after the merge do not alter
// it. A decision counts as released only when it has a release.recorded event
// and a passing decision.recorded at or after it (decisionReleased), so one
// signature of a required quorum cannot stand in for the release. Without a
// release the gate must have approved the PR under rules that differ from
// baselineHash; anything else is a gate bypass and stops the run loudly. An
// empty baselineHash means no decision is known to hold the PR, so only an
// approval is required.
func (r *runner) mergeReleased(ctx context.Context, prNum int, head, baselineHash string) (bool, []apigen.EventRecord, error) {
	run, err := r.newestCheckRun(ctx, head, "success")
	if err != nil {
		return false, nil, err
	}
	if err := r.syncEventLog(ctx); err != nil {
		return false, nil, err
	}
	id := run.ExternalIDValue()
	evs := r.stream.Snapshot()
	releases := releaseEventsForDecision(evs, id)
	policyHash, approved := "", false
	for _, ev := range evs {
		if id == "" || ev.Subject != id {
			continue
		}
		switch ev.Type {
		case "decision.opened":
			key, _ := ev.Payload["key"].(map[string]any)
			policyHash, _ = key["policy_hash"].(string)
		case "decision.recorded":
			passes, _ := payloadBool(ev, "passes")
			approved = passes && payloadString(ev, "outcome") == "approved"
		}
	}
	if decisionReleased(evs, id) {
		return true, releases, nil
	}
	reason := ""
	switch {
	case policyHash == "":
		reason = "the gate has no decision for its check run"
	case baselineHash != "" && policyHash == baselineHash:
		if prNum == 1 {
			reason = fmt.Sprintf("the rules never changed from the starter policy (%s)", short(policyHash))
		} else {
			reason = fmt.Sprintf("the rules never changed from the policy that held PR #%d (%s)", prNum, short(policyHash))
		}
	case !approved:
		reason = "the gate did not approve it"
	default:
		return false, nil, nil
	}
	return false, nil, fmt.Errorf("merge of PR #%d was accepted but no release.recorded event appeared for its decision %s and %s; stopping", prNum, short(id), reason)
}

func (r *runner) pr1MergeReleased(ctx context.Context) (bool, error) {
	released, _, err := r.mergeReleased(ctx, 1, r.state.PR1Head, r.state.StarterHash)
	return released, err
}

// releaseEventForDecision reports whether a release.recorded event belongs to
// decisionID.
func releaseEventForDecision(ev apigen.EventRecord, decisionID string) bool {
	if ev.Subject == decisionID {
		return true
	}
	if action, ok := ev.Payload["action"].(map[string]any); ok {
		if d, _ := action["decision"].(string); d == decisionID {
			return true
		}
	}
	return false
}

// releaseEventsForDecision returns every release.recorded event that belongs
// to decisionID.
func releaseEventsForDecision(evs []apigen.EventRecord, decisionID string) []apigen.EventRecord {
	if decisionID == "" {
		return nil
	}
	var out []apigen.EventRecord
	for _, ev := range evs {
		if ev.Type == "release.recorded" && releaseEventForDecision(ev, decisionID) {
			out = append(out, ev)
		}
	}
	return out
}

// decisionReleased reports whether decisionID was released by a person. The
// gate writes one release.recorded event per signature, before a required
// quorum is met, so a release event alone is not a release: the decision also
// has a passing decision.recorded recorded at or after a release. Any passing
// record after the release counts, not only the last one.
func decisionReleased(evs []apigen.EventRecord, decisionID string) bool {
	releases := releaseEventsForDecision(evs, decisionID)
	if len(releases) == 0 {
		return false
	}
	first := releases[0].Seq
	for _, ev := range releases[1:] {
		if ev.Seq < first {
			first = ev.Seq
		}
	}
	for _, ev := range evs {
		if ev.Type != "decision.recorded" || ev.Subject != decisionID {
			continue
		}
		if passes, _ := payloadBool(ev, "passes"); passes && ev.Seq >= first {
			return true
		}
	}
	return false
}

// finishPR1Merge checks that the gate allowed the merge, saves pr1_merged and
// prints it. how is the line for a released PR; empty means PR #1 was already
// merged when mc play looked.
func (r *runner) finishPR1Merge(ctx context.Context, bob *demo.PersonClient, sha, how string) error {
	if sha == "" {
		return errors.New("merged PR #1 has no merge commit sha")
	}
	released, err := r.pr1MergeReleased(ctx)
	if err != nil {
		return err
	}
	if how != "" {
		mainSHA, err := bob.GetBranchSHA(ctx, Org, Repo, "main")
		if err != nil {
			return err
		}
		if mainSHA != sha {
			return fmt.Errorf("main = %s after merge, want merge commit %s", mainSHA, sha)
		}
	}
	r.state.PR1MergeSHA = sha
	r.state.PR1MergeReleased = &released
	r.state.Stage = StagePR1Merged
	if err := r.saveState(); err != nil {
		return err
	}
	switch {
	case how == "":
		r.n.Line("PR #1 was already merged; merge commit %s.", short(sha))
	case released:
		r.n.Line("%s GitHub accepts (HTTP 200). main is now %s.", how, short(sha))
	default:
		r.n.Line("PR #1 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release. main is now %s.", short(sha))
	}
	r.n.Line("Step 7 complete: %s; main is now %s.", pr1Phrase(released, true), short(sha))
	r.n.Line("Next: mc play proposes adding an AI review check through the API. Watch Overview -> Needs you.")
	return nil
}

// bobAndPR1 returns bob's client and PR #1 as GitHub has it now. Both merge
// stages start here: mc play may have been stopped between a merge and the
// state save, and the gate never judges a merged PR again.
func (r *runner) bobAndPR1(ctx context.Context) (*demo.PersonClient, demo.PRInfo, error) {
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return nil, demo.PRInfo{}, err
	}
	bob, err := world.PersonFor(AuthorLogin)
	if err != nil {
		return nil, demo.PRInfo{}, err
	}
	pr, err := bob.GetPR(ctx, Org, Repo, r.state.PR1)
	return bob, pr, err
}

// stageMergeRefused has bob try to merge PR #1 while it is held: GitHub must
// refuse with 405 and main must stay at the base commit. If the person
// already released PR #1, the attempt is skipped; if the attempt succeeds,
// finishPR1Merge checks that the gate allowed it.
func (r *runner) stageMergeRefused(ctx context.Context) error {
	r.setStep("try merging PR #1 while held")
	bob, pr, err := r.bobAndPR1(ctx)
	if err != nil {
		return err
	}
	if pr.Merged {
		return r.finishPR1Merge(ctx, bob, pr.MergeCommitSHA, "")
	}
	cur, err := r.currentDecision(ctx, r.state.PR1, r.state.PR1Head)
	if err != nil {
		return err
	}
	if cur != nil && decisionReleased(r.stream.Snapshot(), cur.DecisionId) {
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
		return r.finishPR1Merge(ctx, bob, sha, "PR #1 was released just before Bob's merge attempt.")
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

// stageReleaseAndMergePR1 waits for the gate's current decision for PR #1 to
// pass, then merges PR #1. If GitHub still refuses, it tries again when the
// gate records something new.
func (r *runner) stageReleaseAndMergePR1(ctx context.Context) error {
	r.setStep("wait for PR #1 release")
	bob, pr, err := r.bobAndPR1(ctx)
	if err != nil {
		return err
	}
	if pr.Merged {
		return r.finishPR1Merge(ctx, bob, pr.MergeCommitSHA, "")
	}
	r.n.Line("Waiting for %s to release PR #1 in the browser (Holds -> PR #1 -> Review and release, or Overview -> Needs you).", OwnerLogin)
	refusedID := ""
	for {
		d, err := r.waitDecision(ctx, 0, r.state.PR1, r.state.PR1Head, decisionPasses)
		if err != nil {
			return err
		}
		seen := r.lastSeq()
		status, sha, body, err := bob.MergePR(ctx, Org, Repo, r.state.PR1)
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			return r.finishPR1Merge(ctx, bob, sha, "Bob merges PR #1 again.")
		case http.StatusMethodNotAllowed:
		default:
			return fmt.Errorf("merge PR #1 after release: HTTP %d, want 200: %s", status, body)
		}
		if refusedID != d.DecisionId {
			refusedID = d.DecisionId
			r.n.Line("GitHub refused to merge PR #1 again (HTTP 405): %s. Trying again when the gate records something new.", body)
		}
		if _, err := waitEvents(ctx, r.stream, wakeFallback, func(evs []apigen.EventRecord) bool { return lastSeq(evs) > seen }); err != nil {
			return err
		}
	}
}

// stageProposeAICheck posts the first-check policy change, or moves on if the
// policy already has first-check.
func (r *runner) stageProposeAICheck(ctx context.Context) error {
	r.setStep("prepare AI review check proposal")
	return r.proposeAICheck(ctx, "")
}

// proposeAICheck builds the change from the gate's latest policy. It loads the
// log first: a policy the stream has not delivered yet would otherwise be
// undone by the proposal. reason says why an earlier proposal is replaced.
func (r *runner) proposeAICheck(ctx context.Context, reason string) error {
	if err := r.syncEventLog(ctx); err != nil {
		return err
	}
	_, current, ok := latestVerifiedPolicy(r.stream.Snapshot())
	if !ok {
		return errors.New("no verified policy.version event to build the AI review check change from")
	}
	if !policyHasCheck(current, firstcheck.CheckID) {
		return r.postAICheckProposal(ctx, current, reason)
	}
	hash := engine.HashPolicy(current)
	r.state.PolicyHash = hash
	r.state.Stage = StageAIApplied
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Policy %s already includes first-check; not proposing it again.", short(hash))
	return nil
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
			if err := r.proposeAICheck(ctx, reason); err != nil || r.state.Stage == StageAIApplied {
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
	d, err := r.awaitDecision(ctx, pr.Number, r.state.PR3Head, "held", false, "failure",
		map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"},
		"Waiting for PR #3 decision (ci-workflow-edits pass, first-check deny) and signer settlement...")
	if err != nil {
		return err
	}
	r.setStep("read PR #3 AI finding")
	if firstCheckDenied(d) {
		// The finding is read after the decision, so a rule change in between
		// can take it away; the recorded decision still stands.
		if err := r.printAIFinding(ctx); err != nil {
			if ctx.Err() != nil || isReadTokenExpired(err) {
				return err
			}
			r.n.Line("PR #3 first-check finding could not be printed (%v); continuing with the recorded outcome.", err)
		}
	}
	r.state.PR3DecisionID = d.DecisionId
	r.state.Stage = StagePR3Settled
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("%s; left open.", decisionLine(pr.Number, d))
	if decisionReleased(r.stream.Snapshot(), d.DecisionId) {
		r.n.Line("PR #3 was released by a person; the demo leaves it as it is.")
	} else if d.Status == "held" && firstCheckDenied(d) {
		r.n.Line("Step 9 complete: PR #3 \"Speed up login\" is held by the AI check; nobody releases this one.")
	} else {
		r.n.Line("Step 9 complete: PR #3 \"Speed up login\" settled %s; nobody releases this one.", d.Status)
	}
	return nil
}

// bobAndPR returns bob's client and the PR as GitHub has it now. The PR #4
// stages start here: mc play may have been stopped between a merge and the
// state save, and the gate never judges a merged PR again.
func (r *runner) bobAndPR(ctx context.Context, number int) (*demo.PersonClient, demo.PRInfo, error) {
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return nil, demo.PRInfo{}, err
	}
	bob, err := world.PersonFor(AuthorLogin)
	if err != nil {
		return nil, demo.PRInfo{}, err
	}
	pr, err := bob.GetPR(ctx, Org, Repo, number)
	return bob, pr, err
}

// stageAwaitPR4 waits for the gate's settled decision for PR #4 and its check
// run, then saves pr4_settled. If the decision held PR #4 and the check
// ci-workflow-edits denied it, its policy hash becomes the baseline a merge
// without a release must differ from. Rules that approve the PR despite a
// deny did not hold it, so they set no baseline.
func (r *runner) stageAwaitPR4(ctx context.Context) error {
	pr := storefrontPR(4)
	bob, info, err := r.bobAndPR(ctx, pr.Number)
	if err != nil {
		return err
	}
	if info.Merged {
		return r.finishPR4Merge(ctx, bob, info.MergeCommitSHA, "")
	}
	d, err := r.awaitDecision(ctx, pr.Number, r.state.PR4Head, "held", false, "failure",
		map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"},
		"Waiting for PR #4 decision (ci-workflow-edits deny, first-check pass) and signer settlement...")
	if err != nil {
		return err
	}
	if d.Status == "held" && checkDenied(d, "ci-workflow-edits") {
		r.state.PR4HeldPolicyHash = d.PolicyHash
	}
	r.state.PR4DecisionID = d.DecisionId
	r.state.Stage = StagePR4Settled
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("%s; left open.", decisionLine(pr.Number, d))
	return nil
}

// normalizePR4Baseline drops a saved held-policy baseline that never held PR
// #4. An older run saved it whenever ci-workflow-edits denied, even when the
// rules approved the PR despite the deny; such a merge without a release is
// an allowed approval under changed rules, not a merge under the policy that
// held PR #4. A held decision (including one released early, whose recorded
// outcome stays held) keeps its baseline.
func (r *runner) normalizePR4Baseline() error {
	if r.state.PR4HeldPolicyHash == "" || r.state.PR4DecisionID == "" {
		return nil
	}
	outcome, ok := decisionOutcomeFor(r.stream.Snapshot(), r.state.PR4DecisionID)
	if !ok || outcome == "held" {
		return nil
	}
	r.state.PR4HeldPolicyHash = ""
	return r.saveState()
}

// decisionOutcomeFor returns the outcome of the last decision.recorded event
// for decisionID.
func decisionOutcomeFor(evs []apigen.EventRecord, decisionID string) (string, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "decision.recorded" || ev.Subject != decisionID {
			continue
		}
		return payloadString(ev, "outcome"), true
	}
	return "", false
}

func checkDenied(d *apigen.Decision, checkID string) bool {
	if d == nil {
		return false
	}
	for _, v := range d.Verdicts {
		if v.Check != checkID {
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

// stageReleaseAndMergePR4 waits for a passing decision for PR #4 (any allowed
// person's release counts), merges PR #4 and saves pr4_merged. While it waits
// it keeps Carol's status current, printing her status line when she can no
// longer release.
func (r *runner) stageReleaseAndMergePR4(ctx context.Context) error {
	r.setStep("wait for PR #4 release")
	if err := r.normalizePR4Baseline(); err != nil {
		return err
	}
	bob, info, err := r.bobAndPR(ctx, 4)
	if err != nil {
		return err
	}
	if info.Merged {
		return r.finishPR4Merge(ctx, bob, info.MergeCommitSHA, "")
	}
	alreadyPasses := false
	if d, err := r.currentDecision(ctx, 4, r.state.PR4Head); err != nil {
		return err
	} else if d != nil && decisionSettled(d) && decisionPasses(d) {
		alreadyPasses = true
	}
	lastStatus := ""
	onAsk := func(ctx context.Context) error {
		st, err := r.carolStatus(ctx)
		if err != nil {
			return err
		}
		if st.key == lastStatus {
			return nil
		}
		lastStatus = st.key
		if st.ready {
			r.n.Line("Waiting for %s to release PR #4 in the browser (Holds -> PR #4 -> Review and release, or Overview -> Needs you).", SecondReviewerLogin)
		} else {
			r.n.Line("%s", st.line)
		}
		return nil
	}
	if alreadyPasses {
		r.n.Line("PR #4 already passed; merging it now.")
		onAsk = nil
	} else if st, err := r.carolStatus(ctx); err != nil {
		return err
	} else {
		lastStatus = st.key
		if st.ready {
			r.n.Line("Waiting for %s to release PR #4 in the browser (Holds -> PR #4 -> Review and release, or Overview -> Needs you).", SecondReviewerLogin)
		} else {
			r.n.Line("%s", st.line)
		}
	}
	refusedID := ""
	for {
		d, err := r.waitDecisionWatch(ctx, 0, 4, r.state.PR4Head, decisionPasses, onAsk)
		if err != nil {
			return err
		}
		seen := r.lastSeq()
		status, sha, body, err := bob.MergePR(ctx, Org, Repo, 4)
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			return r.finishPR4Merge(ctx, bob, sha, "Bob merges PR #4 after the release.")
		case http.StatusMethodNotAllowed:
		default:
			return fmt.Errorf("merge PR #4 after release: HTTP %d, want 200: %s", status, body)
		}
		if refusedID != d.DecisionId {
			refusedID = d.DecisionId
			r.n.Line("GitHub refused to merge PR #4 (HTTP 405): %s. Trying again when the gate records something new.", body)
		}
		if _, err := waitEvents(ctx, r.stream, wakeFallback, func(evs []apigen.EventRecord) bool { return lastSeq(evs) > seen }); err != nil {
			return err
		}
	}
}

// finishPR4Merge checks that the gate allowed PR #4's merge, saves pr4_merged
// and prints Step 11, naming everyone whose key signed the release.
func (r *runner) finishPR4Merge(ctx context.Context, bob *demo.PersonClient, sha, how string) error {
	if sha == "" {
		return errors.New("merged PR #4 has no merge commit sha")
	}
	released, releaseEvents, err := r.mergeReleased(ctx, 4, r.state.PR4Head, r.state.PR4HeldPolicyHash)
	if err != nil {
		return err
	}
	var signers []string
	if released {
		signers, err = r.releaseSignerLogins(ctx, releaseEvents)
		if err != nil {
			return err
		}
	}
	if how != "" {
		mainSHA, err := bob.GetBranchSHA(ctx, Org, Repo, "main")
		if err != nil {
			return err
		}
		if mainSHA != sha {
			return fmt.Errorf("main = %s after merge, want merge commit %s", mainSHA, sha)
		}
	}
	r.state.PR4MergeSHA = sha
	r.state.PR4MergeReleased = &released
	r.state.Stage = StagePR4Merged
	if err := r.saveState(); err != nil {
		return err
	}
	switch {
	case how == "":
		r.n.Line("PR #4 was already merged; merge commit %s.", short(sha))
	case released:
		r.n.Line("%s GitHub accepts (HTTP 200). main is now %s.", how, short(sha))
	default:
		r.n.Line("PR #4 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release. main is now %s.", short(sha))
	}
	switch {
	case released && len(signers) > 0:
		r.n.Line("Step 11 complete: PR #4 was released by %s and merged; main is now %s.", strings.Join(signers, ", "), short(sha))
	case released:
		r.n.Line("Step 11 complete: PR #4 was released and merged; main is now %s.", short(sha))
	default:
		r.n.Line("Step 11 complete: PR #4 was merged without a release; main is now %s.", short(sha))
	}
	r.n.Line("Next: open Audit in the browser to read the whole log in words (step 12).")
	return nil
}

// releaseSignerLogins matches the credential_id of every release assertion to
// the keys list and returns the signers' GitHub logins, sorted and unique.
func (r *runner) releaseSignerLogins(ctx context.Context, releases []apigen.EventRecord) ([]string, error) {
	credIDs := map[string]bool{}
	for _, ev := range releases {
		raw, ok := ev.Payload["assertions"].([]any)
		if !ok {
			continue
		}
		for _, item := range raw {
			assertion, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if id, _ := assertion["credential_id"].(string); id != "" {
				credIDs[id] = true
			}
		}
	}
	if len(credIDs) == 0 {
		return nil, nil
	}
	var keys apigen.KeyList
	if err := r.getJSONInto(ctx, "/v1/keys", &keys); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var logins []string
	for _, k := range keys.Items {
		if !credIDs[k.CredentialId] {
			continue
		}
		login := k.Person.GithubLogin
		if login == "" {
			login = k.Person.PersonId
		}
		if login != "" && !seen[login] {
			seen[login] = true
			logins = append(logins, login)
		}
	}
	sort.Strings(logins)
	return logins, nil
}

// printAIFinding reads PR #3's content through the API with the read token and
// prints the finding the gate recorded from the first-check run.
func (r *runner) printAIFinding(ctx context.Context) error {
	data, err := r.getJSON(ctx, fmt.Sprintf("/v1/prs/%s/%s/%d/content", url.PathEscape(Org), url.PathEscape(Repo), r.state.PR3))
	if err != nil {
		return err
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

func (r *runner) tailEvents(ctx context.Context, lastSeq int64) error {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	pr3Released := false
	for {
		evs := r.stream.Snapshot()
		for _, ev := range evs {
			if ev.Seq <= lastSeq {
				continue
			}
			lastSeq = ev.Seq
			if !pr3Released && r.state != nil && r.state.PR3DecisionID != "" &&
				(ev.Subject == r.state.PR3DecisionID || releaseEventForDecision(ev, r.state.PR3DecisionID)) &&
				(ev.Type == "decision.recorded" || ev.Type == "release.recorded") &&
				decisionReleased(evs, r.state.PR3DecisionID) {
				pr3Released = true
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
// true. A positive limit ends the wait early without an error.
func waitEvents(ctx context.Context, stream *demo.EventStream, limit time.Duration, pred func([]apigen.EventRecord) bool) ([]apigen.EventRecord, error) {
	start := time.Now()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if err := stream.Err(); err != nil {
			return nil, markReadTokenError(fmt.Errorf("event stream error: %w", err))
		}
		evs := stream.Snapshot()
		if pred(evs) || (limit > 0 && time.Since(start) >= limit) {
			return evs, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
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
	line := fmt.Sprintf("PR #%d %s", prNum, d.Status)
	if checks := decisionChecks(d); checks != "" {
		line += ": " + checks
	}
	return line + fmt.Sprintf("; decision %s passes=%v; signer posted %s", short(d.DecisionId), decisionPasses(d), d.Settlement.Conclusion)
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
	outcome := string(d.Status)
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
// head and returns its decision id. It is only a fallback for an older state
// file without a saved decision id; the decision must still pass
// decisionReleased.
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

// releaseRecordedForDecision returns the last release.recorded event for
// decisionID. One release event is not a release; use decisionReleased to
// decide whether a decision was released.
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
