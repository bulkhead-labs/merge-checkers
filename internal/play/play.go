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
	// recheckPolicyChanged records the PRs whose recheck decision was
	// opened under a policy other than the setup policy, so the ready line
	// does not claim their outcome.
	recheckPolicyChanged map[int]bool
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
	if prs := r.changedPolicyRecheckPRs(); len(prs) > 0 {
		r.n.Line("Playground ready: seeded stages complete: PR #1 was released and merged; %s rechecked under a different policy than the setup policy (see above).", strings.Join(prs, " and "))
	} else {
		r.n.Line("Playground ready: seeded stages complete: PR #1 was released and merged; PR #2 was rechecked and approved; PR #3 was rechecked and held by first-check.")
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
		AppURL:          r.opts.Stack.AppURL,
		GhfakeAPIURL:    r.opts.Stack.GhfakeAPIURL,
		GhfakeGitURL:    r.opts.Stack.GhfakeGitURL,
		InviteURL:       r.opts.InviteURL,
		SetupCode:       r.opts.SetupCode,
		ModelScriptPath: r.opts.ModelScriptPath,
		Resumed:         !fresh,
		Stage:           r.state.Stage,
	}))
	if fresh {
		r.n.Line("Prepared ghfake world: org %s, users %s (owner), %s (write) and %s (write), private repo %s/%s with %d base files, dev App %s installed, ruleset #%d (%s required, empty bypass). main starts at %s.",
			Org, OwnerLogin, AuthorLogin, SecondReviewerLogin, Org, Repo, len(StorefrontBaseFiles()), r.opts.Stack.AppID, r.state.RulesetID, checkname.ContextFor("main"), short(r.state.BaseSHA))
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
			err = r.stageOpenPR(ctx, storefrontPR(1), &r.state.PR1, &r.state.PR1Head, StagePR1Opened)
		case StagePR1Opened:
			err = r.stageAwaitPR1(ctx)
		case StagePR1Settled:
			err = r.stageOpenPR(ctx, storefrontPR(2), &r.state.PR2, &r.state.PR2Head, StagePR2Opened)
		case StagePR2Opened:
			err = r.stageAwaitPR2(ctx)
		case StagePR2Settled:
			err = r.stageOpenPR(ctx, storefrontPR(3), &r.state.PR3, &r.state.PR3Head, StagePR3Opened)
		case StagePR3Opened:
			err = r.stageAwaitPR3(ctx)
		case StagePR3Settled:
			err = r.stageCreateRelease(ctx)
		case StageReleaseRequested:
			err = r.stageAwaitRelease(ctx)
		case StageReleased:
			err = r.stageMerge(ctx)
		case StageMerged:
			err = r.stageMarkReady()
		case StageReady:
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
	r.n.Line("Setup policy proposal %s created: checks ci-workflow-edits + first-check (production prompt, scripted fake-model verdicts), repo %s/%s, privileged .github/workflows, release 1/1 alice, synced passkeys allowed after setup, delays 0.",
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
	r.n.Line("Pushed %s (%s) and opened PR #%d %q as bob.", pr.Branch, short(*head), *number, pr.Title)
	return nil
}

// awaitPRSpec describes one opened PR's expected decision and the extra step
// to run after its check run settles and before the stage is saved.
type awaitPRSpec struct {
	PR         PRSpec
	Head       *string
	DecisionID *string
	Base       string
	Outcome    string
	Passes     bool
	Conclusion string
	Checks     map[string]string
	NextStage  string
	WaitLine   string
	DoneLine   func(decisionID string) string
	Extra      func(ctx context.Context, decisionID string) error
}

func (r *runner) awaitPR(ctx context.Context, spec awaitPRSpec) error {
	prNum := spec.PR.Number
	r.setStep(fmt.Sprintf("wait for PR #%d decision", prNum))
	r.n.Line("%s", spec.WaitLine)
	evs, err := waitDecisionEventsAt(ctx, r.stream, r.opts.DecisionTimeout, *spec.Head, spec.Base)
	if err != nil {
		return err
	}
	open := decisionOpenedFor(evs, *spec.Head, spec.Base)
	decisionID := decisionIDFromOpen(open)
	if decisionID == "" {
		return fmt.Errorf("PR #%d decision.opened has no decision id", prNum)
	}
	if hash := decisionPolicyHash(open); hash != "" && hash != r.state.PolicyHash {
		return fmt.Errorf("PR #%d decision policy_hash = %q, want %q", prNum, hash, r.state.PolicyHash)
	}
	if err := verifySettledDecision(evs, decisionID, spec.Outcome, spec.Passes, spec.Conclusion, spec.Checks); err != nil {
		return err
	}
	if _, err := r.ensureWorld(ctx); err != nil {
		return err
	}
	r.setStep(fmt.Sprintf("wait for PR #%d check run", prNum))
	if err := r.waitCheckRun(ctx, worldChecks(r), *spec.Head, decisionID, spec.Conclusion); err != nil {
		return err
	}
	if spec.Extra != nil {
		if err := spec.Extra(ctx, decisionID); err != nil {
			return err
		}
	}
	*spec.DecisionID = decisionID
	r.state.Stage = spec.NextStage
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("%s", spec.DoneLine(decisionID))
	return nil
}

func (r *runner) stageAwaitPR1(ctx context.Context) error {
	pr := storefrontPR(1)
	return r.awaitPR(ctx, awaitPRSpec{
		PR:         pr,
		Head:       &r.state.PR1Head,
		DecisionID: &r.state.PR1DecisionID,
		Base:       r.state.BaseSHA,
		Outcome:    "held",
		Passes:     false,
		Conclusion: "failure",
		Checks:     map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"},
		NextStage:  StagePR1Settled,
		WaitLine:   "Waiting for PR #1 decision (ci-workflow-edits deny, first-check pass) and signer settlement...",
		DoneLine: func(id string) string {
			return fmt.Sprintf("PR #%d held: ci-workflow-edits deny, first-check pass; decision %s passes=false; signer posted failure.", pr.Number, short(id))
		},
		Extra: r.mergeHeldPR1,
	})
}

func (r *runner) stageAwaitPR2(ctx context.Context) error {
	pr := storefrontPR(2)
	return r.awaitPR(ctx, awaitPRSpec{
		PR:         pr,
		Head:       &r.state.PR2Head,
		DecisionID: &r.state.PR2DecisionID,
		Base:       r.state.BaseSHA,
		Outcome:    "approved",
		Passes:     true,
		Conclusion: "success",
		Checks:     map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"},
		NextStage:  StagePR2Settled,
		WaitLine:   "Waiting for PR #2 decision (ci-workflow-edits pass, first-check pass) and signer settlement...",
		DoneLine: func(id string) string {
			return fmt.Sprintf("PR #%d approved: ci-workflow-edits pass, first-check pass; decision %s passes=true; signer posted success; left open and mergeable.", pr.Number, short(id))
		},
	})
}

func (r *runner) stageAwaitPR3(ctx context.Context) error {
	pr := storefrontPR(3)
	return r.awaitPR(ctx, awaitPRSpec{
		PR:         pr,
		Head:       &r.state.PR3Head,
		DecisionID: &r.state.PR3DecisionID,
		Base:       r.state.BaseSHA,
		Outcome:    "held",
		Passes:     false,
		Conclusion: "failure",
		Checks:     map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"},
		NextStage:  StagePR3Settled,
		WaitLine:   "Waiting for PR #3 decision (ci-workflow-edits pass, first-check deny) and signer settlement...",
		DoneLine: func(id string) string {
			return fmt.Sprintf("PR #%d held: ci-workflow-edits pass, first-check deny; decision %s passes=false; signer posted failure; left open.", pr.Number, short(id))
		},
		Extra: r.printAIFinding,
	})
}

// mergeHeldPR1 tries to merge PR #1 while it is held: GitHub must refuse with
// 405 and main must stay at the base commit.
func (r *runner) mergeHeldPR1(ctx context.Context, _ string) error {
	r.setStep("try merging PR #1 while held")
	world, err := r.ensureWorld(ctx)
	if err != nil {
		return err
	}
	bob, err := world.PersonFor(AuthorLogin)
	if err != nil {
		return err
	}
	status, sha, body, err := bob.MergePR(ctx, Org, Repo, r.state.PR1)
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		return fmt.Errorf("merge of held PR #1 was accepted (HTTP 200): %s", body)
	}
	if status != http.StatusMethodNotAllowed {
		return fmt.Errorf("merge of held PR #1: HTTP %d, want 405: %s", status, body)
	}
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
	r.n.Line("Bob tries to merge PR #1. GitHub refuses (HTTP 405): %s. main is still %s.", reply.Message, short(mainSHA))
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
		return fmt.Errorf("get PR #3 content: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(tail(data, 512))))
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
			r.n.Line("Release request %s is %s; open Holds -> PR #%d -> Review and release to create and sign a new request.",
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

// stageMerge merges PR #1 after its signed release and rechecks the open PRs
// against the new main. A resume after the merge but before saving the merge
// sha reads the PR first and carries on.
func (r *runner) stageMerge(ctx context.Context) error {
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
			r.state.PR1MergeSHA = pr.MergeCommitSHA
			if err := r.saveState(); err != nil {
				return err
			}
			r.n.Line("PR #%d was already merged; merge commit %s.", r.state.PR1, short(r.state.PR1MergeSHA))
		} else {
			status, sha, body, err := bob.MergePR(ctx, Org, Repo, r.state.PR1)
			if err != nil {
				return err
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
			r.state.PR1MergeSHA = sha
			if err := r.saveState(); err != nil {
				return err
			}
			r.n.Line("Bob merges PR #1 again. GitHub accepts (HTTP 200). main is now %s.", short(sha))
		}
	}
	base := r.state.PR1MergeSHA
	if err := r.recheckPR(ctx, 2, r.state.PR2Head, &r.state.PR2DecisionID, base, "approved", true, "success", map[string]string{
		"ci-workflow-edits": "pass", "first-check": "pass",
	}); err != nil {
		return err
	}
	if err := r.recheckPR(ctx, 3, r.state.PR3Head, &r.state.PR3DecisionID, base, "held", false, "failure", map[string]string{
		"ci-workflow-edits": "pass", "first-check": "deny",
	}); err != nil {
		return err
	}
	r.state.Stage = StageMerged
	return r.saveState()
}

// recheckPR waits for an open PR's decision on the merge commit base. If the
// person changed the policy meanwhile, it prints the outcome and does not
// fail.
func (r *runner) recheckPR(ctx context.Context, prNum int, head string, decisionID *string, base, wantOutcome string, wantPasses bool, wantConclusion string, wantChecks map[string]string) error {
	r.setStep(fmt.Sprintf("wait for PR #%d recheck on new base", prNum))
	r.n.Line("Waiting for PR #%d recheck on the new main (%s)...", prNum, short(base))
	evs, err := waitDecisionEventsAt(ctx, r.stream, r.opts.DecisionTimeout, head, base)
	if err != nil {
		return err
	}
	open := decisionOpenedFor(evs, head, base)
	id := decisionIDFromOpen(open)
	if id == "" {
		return fmt.Errorf("PR #%d recheck decision.opened has no decision id", prNum)
	}
	if hash := decisionPolicyHash(open); hash != "" && hash != r.state.PolicyHash {
		outcome := ""
		if rec := latestDecisionRecorded(evs, id); rec != nil {
			outcome = payloadString(*rec, "outcome")
		}
		if r.recheckPolicyChanged == nil {
			r.recheckPolicyChanged = map[int]bool{}
		}
		r.recheckPolicyChanged[prNum] = true
		r.n.Line("PR #%d was rechecked under policy %s, not the setup policy; outcome %s; not failing.", prNum, short(hash), outcome)
		*decisionID = id
		return r.saveState()
	}
	if err := verifySettledDecision(evs, id, wantOutcome, wantPasses, wantConclusion, wantChecks); err != nil {
		return err
	}
	*decisionID = id
	if err := r.saveState(); err != nil {
		return err
	}
	r.n.Line("PR #%d rechecked on the new main: %s; decision %s passes=%v.", prNum, wantOutcome, short(id), wantPasses)
	return nil
}

// changedPolicyRecheckPRs lists the PRs whose recheck ran under a policy other
// than the setup policy, in PR order.
func (r *runner) changedPolicyRecheckPRs() []string {
	var out []string
	for _, n := range []int{2, 3} {
		if r.recheckPolicyChanged[n] {
			out = append(out, fmt.Sprintf("PR #%d", n))
		}
	}
	return out
}

func (r *runner) stageMarkReady() error {
	r.setStep("mark playground ready")
	r.state.Stage = StageReady
	return r.saveState()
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

func waitDecisionEventsAt(ctx context.Context, stream *demo.EventStream, timeout time.Duration, head, base string) ([]apigen.EventRecord, error) {
	return waitEvents(ctx, stream, timeout, "decision for head "+short(head)+" on base "+short(base), func(evs []apigen.EventRecord) (bool, error) {
		open := decisionOpenedFor(evs, head, base)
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

func decisionOpenedFor(evs []apigen.EventRecord, head, base string) *apigen.EventRecord {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type != "decision.opened" {
			continue
		}
		if key := payloadKey(&ev); key != nil {
			h, _ := key["head"].(string)
			b, _ := key["base"].(string)
			if h == head && b == base {
				return &ev
			}
			continue
		}
		if payloadString(ev, "head") == head && payloadString(ev, "base") == base {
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
