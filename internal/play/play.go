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
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	pr1Branch  = "bob/ci-edit"
	pr2Branch  = "bob/docs-edit"
	pr1Title   = "workflow change"
	pr2Title   = "docs change"
	pr1Path    = ".github/workflows/ci.yml"
	pr1Content = "name: ci\non: [push]\njobs: {}\n"
	pr2Path    = "README.md"
	pr2Content = "docs edit\n"

	defaultHumanTimeout    = 30 * time.Minute
	defaultDecisionTimeout = 90 * time.Second
	defaultCheckTimeout    = 30 * time.Second
	pollInterval           = 50 * time.Millisecond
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
	HumanTimeout    time.Duration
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
}

// Run performs (or resumes) the seeded playground against the ready stack and
// stays running until ctx is canceled or a step fails. On a failed step it
// prints scrubbed diagnostics and returns a *demo.Failure. Ctrl-C/SIGINT and
// other context cancellation return nil and leave state on disk.
func Run(ctx context.Context, opts Options) error {
	r, err := newRunner(ctx, opts, false)
	if err != nil {
		return fail(opts, r, "prepare", err)
	}
	if err := r.runSeeded(ctx); err != nil {
		if ctx.Err() != nil {
			r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
			return nil
		}
		var f *demo.Failure
		if errors.As(err, &f) {
			return err
		}
		return fail(opts, r, r.step, err)
	}
	r.n.Line("Playground ready: PR #1 released with signer success; PR #2 approved and open.")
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
		var f *demo.Failure
		if errors.As(err, &f) {
			return err
		}
		return fail(opts, r, "tail event stream", err)
	}
	r.n.Line("Stopped (state kept). Resume: mc play --name %s", r.stackName())
	return nil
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
	if opts.HumanTimeout <= 0 {
		opts.HumanTimeout = defaultHumanTimeout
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
		return r, err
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
	r.n.Print(Render(Output{
		Name:            r.stackName(),
		StackDir:        r.opts.Stack.Dir,
		AppOrigin:       r.appOrigin,
		GhfakeAPIURL:    r.opts.Stack.GhfakeAPIURL,
		GhfakeGitURL:    r.opts.Stack.GhfakeGitURL,
		InviteURL:       r.opts.InviteURL,
		SetupCode:       r.opts.SetupCode,
		ModelScriptPath: r.opts.ModelScriptPath,
		Resumed:         !fresh,
		Stage:           r.state.Stage,
	}))
	if fresh {
		r.n.Line("Prepared ghfake world: org %s, users %s (owner) and %s (write), private repo %s/%s, dev App %s installed, ruleset #%d (%s required, empty bypass). main starts at %s.",
			Org, OwnerLogin, AuthorLogin, Org, Repo, r.opts.Stack.AppID, r.state.RulesetID, checkname.ContextFor("main"), short(r.state.BaseSHA))
	} else if r.state.Stage != "" {
		r.n.Line("Resuming playground stack %q from %s (stage %s).", r.stackName(), StateFileName, r.state.Stage)
	}
	for {
		var err error
		switch r.state.Stage {
		case StageWorld:
			err = r.stageEnrollAndPropose(ctx)
		case StageProposalCreated:
			err = r.stageAwaitPolicy(ctx)
		case StagePolicyApplied:
			err = r.stageOpenPR1(ctx)
		case StagePR1Opened:
			err = r.stageAwaitPR1(ctx)
		case StagePR1Settled:
			err = r.stageOpenPR2(ctx)
		case StagePR2Opened:
			err = r.stageAwaitPR2(ctx)
		case StagePR2Settled:
			err = r.stageCreateRelease(ctx)
		case StageReleaseRequested:
			err = r.stageAwaitRelease(ctx)
		case StageReleased:
			return nil
		default:
			return fmt.Errorf("play state has unknown stage %q", r.state.Stage)
		}
		if err != nil {
			return err
		}
	}
}

func (r *runner) saveState() error {
	if err := SaveState(r.opts.Stack.Dir, r.state); err != nil {
		r.setStep("save play state")
		return err
	}
	return nil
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
		return false, fmt.Errorf("read event snapshot: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(tail(data, 512))))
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

func (r *runner) stageEnrollAndPropose(ctx context.Context) error {
	r.setStep("wait for alice enrollment")
	if r.opts.InviteURL != "" {
		r.n.Line("Waiting for alice to enroll with the one-time setup link...")
	} else {
		r.n.Line("Waiting for alice to enroll (no new setup code was issued; sign in at %s with an existing key, or run mc play --name %s --fresh).", r.appOrigin, r.stackName())
	}
	evs, err := waitEvents(ctx, r.stream, r.opts.HumanTimeout, "alice enrollment", func(evs []apigen.EventRecord) (bool, error) {
		if _, ok := enrolledPersonID(evs); !ok {
			return false, nil
		}
		_, _, ok := latestVerifiedPolicy(evs)
		return ok, nil
	}, nil)
	if err != nil {
		return err
	}
	aliceID, ok := enrolledPersonID(evs)
	if !ok {
		return errors.New("credential.enrolled event has no person id")
	}
	_, basePolicy, ok := latestVerifiedPolicy(evs)
	if !ok {
		return errors.New("no verified policy.version event after enrollment")
	}
	r.setStep("build setup policy")
	r.n.Line("Enrollment recorded for alice (person %s).", short(aliceID))
	policy, err := BuildSetupPolicy(basePolicy, r.modelBase, aliceID)
	if err != nil {
		return err
	}
	policyHash := engine.HashPolicy(policy)
	r.setStep("create setup policy proposal")
	resp, err := r.postJSON(ctx, "/v1/proposals", r.opts.ProposeToken, map[string]any{
		"action": map[string]any{"type": "policy.change", "policy": policy},
	}, http.StatusOK, http.StatusCreated)
	if err != nil {
		return err
	}
	var proposal struct {
		ProposalID string `json:"proposal_id"`
		ApproveURL string `json:"approve_url"`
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
	r.state.PersonID = aliceID
	r.state.PolicyHash = policyHash
	r.state.ProposalID = proposal.ProposalID
	r.state.ProposalApproveURL = approve
	r.state.Stage = StageProposalCreated
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Setup policy proposal %s created: checks ci-workflow-edits + first-check (production prompt, scripted fake-model pass), repo %s/%s, privileged .github/workflows, release 1/1 alice, synced passkeys allowed after setup, delays 0.",
		proposal.ProposalID, Org, Repo)
	return nil
}

func (r *runner) stageAwaitPolicy(ctx context.Context) error {
	r.setStep("wait for setup policy approval")
	r.n.Line("Waiting for alice to approve the setup policy proposal %s: %s", r.state.ProposalID, r.state.ProposalApproveURL)
	_, err := waitEvents(ctx, r.stream, r.opts.HumanTimeout, "proposal approval", func(evs []apigen.EventRecord) (bool, error) {
		if !proposalApplied(evs, r.state.ProposalID) {
			return false, nil
		}
		return policyVersionMatches(evs, r.state.PolicyHash), nil
	}, func(evs []apigen.EventRecord) error {
		if proposalSuperseded(evs, r.state.ProposalID) {
			return fmt.Errorf("setup policy proposal %s was superseded; %s", r.state.ProposalID, r.freshHint())
		}
		return nil
	})
	if err != nil {
		return err
	}
	r.n.Line("Policy applied (%s): ci-workflow-edits + first-check, repo %s/%s.", short(r.state.PolicyHash), Org, Repo)
	r.state.Stage = StagePolicyApplied
	return r.saveState()
}

func (r *runner) stageOpenPR1(ctx context.Context) error {
	r.setStep("push PR #1 branch")
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return err
	}
	bobGit, err := world.GitFor(AuthorLogin)
	if err != nil {
		return err
	}
	head := r.state.PR1Head
	if head == "" {
		head, err = bobGit.Push(ctx, Org, Repo, pr1Branch, map[string]string{
			pr1Path: pr1Content,
		}, "edit workflow")
		if err != nil {
			return err
		}
		r.state.PR1Head = head
		if err := r.saveState(); err != nil {
			return err
		}
	}
	r.setStep("open PR #1")
	if r.state.PR1 == 0 {
		bob, err := world.PersonFor(AuthorLogin)
		if err != nil {
			return err
		}
		pr, err := bob.CreatePR(ctx, Org, Repo, pr1Title, pr1Branch, "main")
		if err != nil {
			return err
		}
		if pr != 1 {
			return fmt.Errorf("workflow PR number = %d, want 1", pr)
		}
		r.state.PR1 = pr
	}
	r.state.Stage = StagePR1Opened
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Pushed %s (%s) and opened PR #%d %q as bob.", pr1Branch, short(head), r.state.PR1, pr1Title)
	return nil
}

func (r *runner) stageAwaitPR1(ctx context.Context) error {
	r.setStep("wait for PR #1 decision")
	r.n.Line("Waiting for PR #1 decision (ci-workflow-edits deny, first-check pass) and signer settlement...")
	evs, err := waitDecisionEvents(ctx, r.stream, r.opts.DecisionTimeout, r.state.PR1Head)
	if err != nil {
		return err
	}
	open := decisionOpenedForHead(evs, r.state.PR1Head)
	decisionID := decisionIDFromOpen(open)
	if decisionID == "" {
		return errors.New("PR #1 decision.opened has no decision id")
	}
	if hash := decisionPolicyHash(open); hash != "" && hash != r.state.PolicyHash {
		return fmt.Errorf("PR #1 decision policy_hash = %q, want %q", hash, r.state.PolicyHash)
	}
	wantChecks := map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"}
	if err := verifySettledDecision(evs, decisionID, "held", false, "failure", wantChecks); err != nil {
		return err
	}
	if _, err := r.ensureWorld(ctx); err != nil {
		return err
	}
	r.setStep("wait for PR #1 check run")
	if err := r.waitCheckRun(ctx, worldChecks(r), r.state.PR1Head, decisionID, "failure"); err != nil {
		return err
	}
	r.state.PR1DecisionID = decisionID
	r.state.Stage = StagePR1Settled
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("PR #%d held: ci-workflow-edits deny, first-check pass; decision %s passes=false; signer posted failure.", r.state.PR1, short(decisionID))
	return nil
}

func (r *runner) stageOpenPR2(ctx context.Context) error {
	r.setStep("push PR #2 branch")
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return err
	}
	bobGit, err := world.GitFor(AuthorLogin)
	if err != nil {
		return err
	}
	head := r.state.PR2Head
	if head == "" {
		head, err = bobGit.Push(ctx, Org, Repo, pr2Branch, map[string]string{
			pr2Path: pr2Content,
		}, "edit docs")
		if err != nil {
			return err
		}
		r.state.PR2Head = head
		if err := r.saveState(); err != nil {
			return err
		}
	}
	r.setStep("open PR #2")
	if r.state.PR2 == 0 {
		bob, err := world.PersonFor(AuthorLogin)
		if err != nil {
			return err
		}
		pr, err := bob.CreatePR(ctx, Org, Repo, pr2Title, pr2Branch, "main")
		if err != nil {
			return err
		}
		if pr != 2 {
			return fmt.Errorf("clean PR number = %d, want 2", pr)
		}
		r.state.PR2 = pr
	}
	r.state.Stage = StagePR2Opened
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Pushed %s (%s) and opened PR #%d %q as bob.", pr2Branch, short(head), r.state.PR2, pr2Title)
	return nil
}

func (r *runner) stageAwaitPR2(ctx context.Context) error {
	r.setStep("wait for PR #2 decision")
	r.n.Line("Waiting for PR #2 decision (ci-workflow-edits pass, first-check pass) and signer settlement...")
	evs, err := waitDecisionEvents(ctx, r.stream, r.opts.DecisionTimeout, r.state.PR2Head)
	if err != nil {
		return err
	}
	open := decisionOpenedForHead(evs, r.state.PR2Head)
	decisionID := decisionIDFromOpen(open)
	if decisionID == "" {
		return errors.New("PR #2 decision.opened has no decision id")
	}
	if hash := decisionPolicyHash(open); hash != "" && hash != r.state.PolicyHash {
		return fmt.Errorf("PR #2 decision policy_hash = %q, want %q", hash, r.state.PolicyHash)
	}
	wantChecks := map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"}
	if err := verifySettledDecision(evs, decisionID, "approved", true, "success", wantChecks); err != nil {
		return err
	}
	if _, err := r.ensureWorld(ctx); err != nil {
		return err
	}
	r.setStep("wait for PR #2 check run")
	if err := r.waitCheckRun(ctx, worldChecks(r), r.state.PR2Head, decisionID, "success"); err != nil {
		return err
	}
	r.state.PR2DecisionID = decisionID
	r.state.Stage = StagePR2Settled
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("PR #%d approved: ci-workflow-edits pass, first-check pass; decision %s passes=true; signer posted success; left open and mergeable.", r.state.PR2, short(decisionID))
	return nil
}

func worldChecks(r *runner) *demo.PersonClient {
	if r.world == nil {
		return nil
	}
	return r.world.Checks
}

func (r *runner) stageCreateRelease(ctx context.Context) error {
	r.setStep("create release request")
	if r.state.PR1DecisionID == "" {
		return errors.New("PR #1 decision id is missing")
	}
	resp, err := r.postJSON(ctx, "/v1/release-requests", r.opts.ProposeToken, map[string]string{
		"decision_id": r.state.PR1DecisionID,
	}, http.StatusOK, http.StatusCreated)
	if err != nil {
		return err
	}
	var rr struct {
		ReleaseRequestID string `json:"release_request_id"`
		ApproveURL       string `json:"approve_url"`
	}
	if err := json.Unmarshal(resp, &rr); err != nil {
		return fmt.Errorf("decode release request response: %w", err)
	}
	if rr.ReleaseRequestID == "" {
		return errors.New("release request response has no release_request_id")
	}
	approve, err := ResolveApproveURL(r.appOrigin, rr.ApproveURL)
	if err != nil {
		return err
	}
	r.state.ReleaseRequestID = rr.ReleaseRequestID
	r.state.ReleaseApproveURL = approve
	r.state.Stage = StageReleaseRequested
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Release request %s created for PR #1's held decision %s.", rr.ReleaseRequestID, short(r.state.PR1DecisionID))
	return nil
}

func (r *runner) stageAwaitRelease(ctx context.Context) error {
	r.setStep("wait for release approval")
	if r.state.ReleaseRequestID != "" {
		if status, err := r.releaseRequestStatus(ctx, r.state.ReleaseRequestID); err == nil &&
			(status == "expired" || status == "superseded") {
			r.n.Line("Release request %s is %s; open Holds -> PR #%d -> Start release to create and sign a new request.",
				r.state.ReleaseRequestID, status, r.state.PR1)
		}
	}
	r.n.Line("Waiting for alice to sign the release request %s: %s", r.state.ReleaseRequestID, r.state.ReleaseApproveURL)
	evs, err := waitEvents(ctx, r.stream, r.opts.HumanTimeout, "release approval and signer success", func(evs []apigen.EventRecord) (bool, error) {
		if releaseRecordedForDecision(evs, r.state.PR1DecisionID) == nil {
			return false, nil
		}
		rec := latestDecisionRecorded(evs, r.state.PR1DecisionID)
		if rec == nil {
			return false, nil
		}
		passes, ok := payloadBool(*rec, "passes")
		if !ok || !passes {
			return false, nil
		}
		settled := latestSignerSettled(evs, r.state.PR1DecisionID)
		if settled == nil {
			return false, nil
		}
		return payloadString(*settled, "conclusion") == "success", nil
	}, nil)
	if err != nil {
		return err
	}
	if err := verifySettledDecision(evs, r.state.PR1DecisionID, "held", true, "success", map[string]string{
		"ci-workflow-edits": "deny", "first-check": "pass",
	}); err != nil {
		return err
	}
	if _, err := r.ensureWorld(ctx); err != nil {
		return err
	}
	r.setStep("wait for PR #1 released check run")
	if err := r.waitCheckRun(ctx, worldChecks(r), r.state.PR1Head, r.state.PR1DecisionID, "success"); err != nil {
		return err
	}
	// A release request that expired while the stack was stopped may have
	// been replaced by a new one signed through Holds -> PR #1 -> Start
	// release. Match the release.recorded action to the release.requested
	// event that actually produced the release, falling back to the persisted
	// request id when no event matches.
	releasedID := releasedReleaseRequestID(evs, r.state.PR1DecisionID, r.state.ReleaseRequestID)
	r.setStep("verify release request status")
	status, err := r.releaseRequestStatus(ctx, releasedID)
	if err != nil {
		return err
	}
	if status != "released" {
		return fmt.Errorf("release request %s status = %q, want released", releasedID, status)
	}
	if releasedID != r.state.ReleaseRequestID {
		approve, err := ResolveApproveURL(r.appOrigin, "/release-requests/"+releasedID)
		if err != nil {
			return err
		}
		r.state.ReleaseRequestID = releasedID
		r.state.ReleaseApproveURL = approve
	}
	r.state.Stage = StageReleased
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("Release recorded and signed: decision %s now passes=true, signer posted success and release request %s is released.",
		short(r.state.PR1DecisionID), r.state.ReleaseRequestID)
	return nil
}

func (r *runner) releaseRequestStatus(ctx context.Context, id string) (string, error) {
	u := r.appURL + "/v1/release-requests/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+r.opts.ReadToken)
	resp, err := r.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("get release request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("get release request: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("get release request: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(tail(data, 512))))
	}
	var view struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		return "", fmt.Errorf("decode release request: %w", err)
	}
	return view.Status, nil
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
			if line := progressLine(ev); line != "" {
				r.n.Line("%s", line)
			}
		}
		if err := r.stream.Err(); err != nil {
			return err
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

func waitEvents(ctx context.Context, stream *demo.EventStream, timeout time.Duration, desc string, pred func([]apigen.EventRecord) (bool, error), failPred func([]apigen.EventRecord) error) ([]apigen.EventRecord, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		if err := stream.Err(); err != nil {
			return nil, fmt.Errorf("event stream error: %w", err)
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
		case <-timer.C:
			return nil, fmt.Errorf("timed out waiting for %s; events=%v", desc, eventTypes(evs))
		case <-ticker.C:
		}
	}
}

func waitDecisionEvents(ctx context.Context, stream *demo.EventStream, timeout time.Duration, head string) ([]apigen.EventRecord, error) {
	return waitEvents(ctx, stream, timeout, "decision for head "+short(head), func(evs []apigen.EventRecord) (bool, error) {
		open := decisionOpenedForHead(evs, head)
		if open == nil {
			return false, nil
		}
		id := decisionIDFromOpen(open)
		if id == "" {
			return false, nil
		}
		return latestDecisionRecorded(evs, id) != nil && latestSignerSettled(evs, id) != nil, nil
	}, nil)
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

func payloadKey(ev *apigen.EventRecord) map[string]any {
	if ev == nil || ev.Payload == nil {
		return nil
	}
	m, _ := ev.Payload["key"].(map[string]any)
	return m
}

func decisionIDFromOpen(open *apigen.EventRecord) string {
	if open == nil {
		return ""
	}
	if open.Subject != "" {
		return open.Subject
	}
	return payloadString(*open, "decision_id")
}

func decisionOpenedForHead(evs []apigen.EventRecord, head string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "decision.opened" {
			continue
		}
		if key := payloadKey(&ev); key != nil {
			if h, _ := key["head"].(string); h == head {
				return &ev
			}
		}
		if payloadString(ev, "head") == head {
			return &ev
		}
	}
	return nil
}

func decisionPolicyHash(open *apigen.EventRecord) string {
	if open == nil {
		return ""
	}
	if key := payloadKey(open); key != nil {
		if s, _ := key["policy_hash"].(string); s != "" {
			return s
		}
	}
	return payloadString(*open, "policy_hash")
}

func latestDecisionRecorded(evs []apigen.EventRecord, id string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "decision.recorded" && (ev.Subject == id || payloadString(ev, "decision_id") == id) {
			return &ev
		}
	}
	return nil
}

func latestSignerSettled(evs []apigen.EventRecord, id string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "signer.settled" && (ev.Subject == id || payloadString(ev, "decision_id") == id) {
			return &ev
		}
	}
	return nil
}

func latestVerdictForCheck(evs []apigen.EventRecord, id, check string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "verdict.recorded" && (ev.Subject == id || payloadString(ev, "decision_id") == id) && payloadString(ev, "check") == check {
			return &ev
		}
	}
	return nil
}

func latestRunForCheck(evs []apigen.EventRecord, id, check string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "run.recorded" && (ev.Subject == id || payloadString(ev, "decision") == id) && payloadString(ev, "check") == check {
			return &ev
		}
	}
	return nil
}

func verifySettledDecision(evs []apigen.EventRecord, id, wantOutcome string, wantPasses bool, wantConclusion string, checks map[string]string) error {
	rec := latestDecisionRecorded(evs, id)
	if rec == nil {
		return fmt.Errorf("no decision.recorded event for %s", short(id))
	}
	outcome := payloadString(*rec, "outcome")
	passes, havePasses := payloadBool(*rec, "passes")
	if outcome != wantOutcome || !havePasses || passes != wantPasses {
		return fmt.Errorf("decision %s recorded outcome=%q passes=%v, want outcome=%q passes=%v", short(id), outcome, passes, wantOutcome, wantPasses)
	}
	set := latestSignerSettled(evs, id)
	if set == nil {
		return fmt.Errorf("no signer.settled event for %s", short(id))
	}
	if conclusion := payloadString(*set, "conclusion"); conclusion != wantConclusion {
		return fmt.Errorf("signer.settled for %s conclusion = %q, want %q", short(id), conclusion, wantConclusion)
	}
	for check, wantKind := range checks {
		verdict := latestVerdictForCheck(evs, id, check)
		if verdict == nil {
			return fmt.Errorf("no verdict.recorded for check %s on %s", check, short(id))
		}
		if kind := payloadString(*verdict, "kind"); kind != wantKind {
			return fmt.Errorf("verdict for %s on %s = %q, want %q", check, short(id), kind, wantKind)
		}
		run := latestRunForCheck(evs, id, check)
		if run == nil {
			return fmt.Errorf("no run.recorded for check %s on %s", check, short(id))
		}
		if outcome := payloadString(*run, "outcome"); outcome != wantKind {
			return fmt.Errorf("run outcome for %s on %s = %q, want %q", check, short(id), outcome, wantKind)
		}
		if errText := payloadString(*run, "error"); errText != "" {
			return fmt.Errorf("run %s on %s errored: %s", check, short(id), errText)
		}
	}
	return nil
}

func enrolledPersonID(evs []apigen.EventRecord) (string, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == "credential.enrolled" {
			if id := payloadString(ev, "person_id"); id != "" {
				return id, true
			}
		}
	}
	return "", false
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

func policyVersionMatches(evs []apigen.EventRecord, hash string) bool {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "policy.version" || ev.Subject != hash {
			continue
		}
		policy, ok := policyFromEvent(ev)
		return ok && engine.HashPolicy(policy) == hash
	}
	return false
}

func proposalApplied(evs []apigen.EventRecord, id string) bool {
	for _, ev := range evs {
		if ev.Type == "proposal.applied" && (ev.Subject == id || payloadString(ev, "proposal_id") == id) {
			return true
		}
	}
	return false
}

func proposalSuperseded(evs []apigen.EventRecord, id string) bool {
	for _, ev := range evs {
		if ev.Type == "proposal.superseded" && (ev.Subject == id || payloadString(ev, "proposal_id") == id) {
			return true
		}
	}
	return false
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

func payloadAction(ev *apigen.EventRecord) map[string]any {
	if ev == nil || ev.Payload == nil {
		return nil
	}
	action, _ := ev.Payload["action"].(map[string]any)
	return action
}

func actionsEqual(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ab, bb)
}

// releasedReleaseRequestID returns the release request ID whose
// release.requested action matches the latest release.recorded action for
// decisionID, or fallback when no release.requested event matches.
func releasedReleaseRequestID(evs []apigen.EventRecord, decisionID, fallback string) string {
	rec := releaseRecordedForDecision(evs, decisionID)
	recAction := payloadAction(rec)
	if recAction == nil {
		return fallback
	}
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "release.requested" || !actionsEqual(recAction, payloadAction(&ev)) {
			continue
		}
		id := ev.Subject
		if id == "" {
			id = payloadString(ev, "release_request_id")
		}
		if id != "" {
			return id
		}
	}
	return fallback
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
