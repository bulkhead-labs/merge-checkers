package demo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/audit"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// IssueTokenFunc issues the one read-only API token through the host-only
// tokenadmin path. cmd/mc supplies the tokenadmin implementation so
// internal/demo never imports tokenadmin.
type IssueTokenFunc func(ctx context.Context, pool *pgxpool.Pool) (string, error)

// Stack is the ready stack's non-secret connection information, copied from
// stack.json by cmd/mc so internal/demo never imports internal/devstack.
type Stack struct {
	Name         string
	Dir          string
	DatabaseURL  string
	GhfakeAPIURL string
	GhfakeGitURL string
	AppURL       string
	AppID        string
}

// Options configures one demo walkthrough.
type Options struct {
	Stack         Stack
	ControlToken  string
	IssueToken    IssueTokenFunc
	Stdout        io.Writer
	Stderr        io.Writer
	Keep          bool
	SupervisorLog func() []byte
}

// ReadControlToken reads the ghfake control token for a stack from disk.
func ReadControlToken(stackDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(stackDir, "ghfake", "control.token"))
	if err != nil {
		return "", fmt.Errorf("read ghfake control token: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("ghfake control token is empty")
	}
	return token, nil
}

// Run performs the whole walkthrough against the ready stack in opts.Stack
// and narrates it to opts.Stdout. On failure it writes scrubbed diagnostics to
// opts.Stderr. With Keep it prints inspection hints and waits for ctx to be
// canceled before returning; the exit is 1 when the walkthrough failed.
func Run(ctx context.Context, opts Options) error {
	start := time.Now()
	if opts.Stack.Dir == "" {
		return errors.New("demo: stack is required")
	}
	if opts.IssueToken == nil {
		return errors.New("demo: token issuer is required")
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = opts.Stdout
	}
	stackName := opts.Stack.Name
	if stackName == "" {
		stackName = "demo"
	}
	stack := opts.Stack
	secrets := NewSecretSet()
	secrets.Add(opts.ControlToken)
	n := NewNarrator(opts.Stdout)
	n.Header(Header{
		StackDir:     stack.Dir,
		StackFile:    filepath.Join(stack.Dir, "stack.json"),
		AppURL:       stack.AppURL,
		GhfakeAPIURL: stack.GhfakeAPIURL,
		GhfakeGitURL: stack.GhfakeGitURL,
	})

	currentStep := "prepare ghfake world"
	runErr := runSteps(ctx, opts, stack, n, secrets, &currentStep)
	if runErr != nil {
		if ctx.Err() != nil {
			// interrupted while walking: devstack stops and cleans up (keeps
			// state under --keep), not a failed step.
			return nil
		}
		failure := &Failure{
			Step:     currentStep,
			Err:      runErr,
			StackDir: stack.Dir,
			Secrets:  secrets.Values(),
		}
		if opts.SupervisorLog != nil {
			failure.SupervisorLog = string(opts.SupervisorLog())
		}
		failure.Print(opts.Stderr)
		if opts.Keep {
			n.KeepInstructions(stackName, stack.Dir, stack.AppURL, stack.GhfakeAPIURL, stack.DatabaseURL)
			<-ctx.Done()
			return failure
		}
		return failure
	}

	n.Footer(time.Since(start))
	if opts.Keep {
		n.KeepInstructions(stackName, stack.Dir, stack.AppURL, stack.GhfakeAPIURL, stack.DatabaseURL)
		<-ctx.Done()
	}
	return nil
}

func runSteps(ctx context.Context, opts Options, stack Stack, n *Narrator, secrets *SecretSet, currentStep *string) error {
	if stack.AppURL == "" {
		return errors.New("stack has no app URL")
	}

	*currentStep = "prepare ghfake world"
	n.Step(1, "Prepare the ghfake world (control API: org acme, user alice, repo acme/app, dev App install, checks observer)")
	world, err := SetupWorld(ctx, WorldConfig{
		GhfakeAPIURL: stack.GhfakeAPIURL,
		GhfakeGitURL: stack.GhfakeGitURL,
		ControlToken: opts.ControlToken,
		AppID:        stack.AppID,
		WorkRoot:     filepath.Join(stack.Dir, "demo-work"),
		Secrets:      secrets,
	})
	if err != nil {
		return err
	}
	n.Detail("Created org %q, user %q (owner), private repo %s/%s, installed dev App %s and a checks:read observer.", Org, User, Org, Repo, stack.AppID)

	*currentStep = "seed M1 policy"
	n.Step(2, "Seed the M1 policy through policystore.SeedFirst (what mc init does in M5)")
	appDSN, err := store.DSNAs(stack.DatabaseURL, store.RoleApp)
	if err != nil {
		return fmt.Errorf("derive mc_app DSN: %w", err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		return fmt.Errorf("connect as mc_app: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("connect as mc_app: %w", err)
	}
	policy := checks.M1Policy([]string{User}, []string{Org + "/" + Repo})
	policyHash, err := policystore.SeedFirst(ctx, pool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org:    Org,
		Actor:  "demo",
		Policy: policy,
	})
	if err != nil {
		return err
	}
	n.Detail("policy.version %s (actor demo): required rule ci-workflow-edits, privileged path .github/workflows, gated repo acme/app, approver alice.", policyHash)

	*currentStep = "issue read token and open event stream"
	n.Step(3, "Issue a read-only API token through the mc token path and tail GET /v1/events?after=0")
	token, err := opts.IssueToken(ctx, pool)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("token issuer returned an empty token")
	}
	secrets.Add(token)
	n.TokenCurl(stack.AppURL, token)
	stream, err := StartEventStream(ctx, stack.AppURL, token)
	if err != nil {
		return err
	}
	defer stream.Close()
	n.Detail("Tailing the event log with that token; a late curl with after=0 replays everything from seq 1.")

	*currentStep = "push base commit and create ruleset"
	n.Step(4, "Push the base commit and create the required-check ruleset as alice (stands in for mc enforce in M5)")
	appID, err := strconv.ParseInt(stack.AppID, 10, 64)
	if err != nil || appID <= 0 {
		return fmt.Errorf("invalid dev App id %q", stack.AppID)
	}
	baseSHA, err := world.Git.Push(ctx, Org, Repo, "main", map[string]string{
		"README.md": "Merge Checkers demo repository\n",
	}, "initial commit")
	if err != nil {
		return err
	}
	n.Detail("main starts at %s", baseSHA)
	rulesetID, err := world.Person.CreateRuleset(ctx, Org, Repo, appID)
	if err != nil {
		return err
	}
	n.Detail("Created ruleset #%d: %s required and pinned to App %s on refs/heads/main, empty bypass list.", rulesetID, checkname.ContextFor("main"), stack.AppID)

	*currentStep = "workflow PR: push and open PR #1"
	n.Step(5, "Workflow PR: alice adds .github/workflows/ci.yml on branch ci-edit")
	ciHead, err := world.Git.Push(ctx, Org, Repo, "ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow")
	if err != nil {
		return err
	}
	pr1, err := world.Person.CreatePR(ctx, Org, Repo, "workflow change", "ci-edit", "main")
	if err != nil {
		return err
	}
	if pr1 != 1 {
		return fmt.Errorf("workflow PR number = %d, want 1", pr1)
	}
	n.Detail("Pushed %s and opened PR #%d %q.", ciHead, pr1, "workflow change")

	*currentStep = "workflow PR: wait for held decision"
	ciDecisionID, ciEvents, err := waitDecision(ctx, stream, ciHead, 90*time.Second)
	if err != nil {
		return err
	}
	if err := verifyDecision(ciEvents, ciDecisionID, "ci-workflow-edits", "held", false, "deny", "failure"); err != nil {
		return err
	}
	n.Detail("Decision %s is held; the signer posted failure.", ciDecisionID)
	n.Trail(ciEvents, ciHead)

	*currentStep = "workflow PR: verify check run"
	run1, err := waitCheckRun(ctx, world.Checks, Org, Repo, ciHead, ciDecisionID, "failure", 20*time.Second)
	if err != nil {
		return err
	}
	n.CheckRun(ciHead, run1.Status, run1.ConclusionValue(), run1.ExternalIDValue())

	*currentStep = "workflow PR: verify merge refused"
	mainBefore, err := world.Person.GetBranchSHA(ctx, Org, Repo, "main")
	if err != nil {
		return err
	}
	if mainBefore != baseSHA {
		return fmt.Errorf("main = %s before merge, want base %s", mainBefore, baseSHA)
	}
	status1, _, body1, err := world.Person.MergePR(ctx, Org, Repo, pr1)
	if err != nil {
		return err
	}
	if status1 != 405 {
		return fmt.Errorf("merge of held PR #%d returned HTTP %d, want 405: %s", pr1, status1, body1)
	}
	mainAfter, err := world.Person.GetBranchSHA(ctx, Org, Repo, "main")
	if err != nil {
		return err
	}
	if mainAfter != mainBefore {
		return fmt.Errorf("main moved on refused merge: %s -> %s", mainBefore, mainAfter)
	}
	n.MergeRefused(pr1, status1, mainBefore)

	*currentStep = "clean PR: push and open PR #2"
	n.Step(6, "Clean PR: alice edits README.md only on branch docs-edit")
	docsHead, err := world.Git.Push(ctx, Org, Repo, "docs-edit", map[string]string{
		"README.md": "docs edit\n",
	}, "edit docs")
	if err != nil {
		return err
	}
	pr2, err := world.Person.CreatePR(ctx, Org, Repo, "docs change", "docs-edit", "main")
	if err != nil {
		return err
	}
	if pr2 != 2 {
		return fmt.Errorf("clean PR number = %d, want 2", pr2)
	}
	n.Detail("Pushed %s and opened PR #%d %q.", docsHead, pr2, "docs change")

	*currentStep = "clean PR: wait for approved decision"
	docsDecisionID, docsEvents, err := waitDecision(ctx, stream, docsHead, 90*time.Second)
	if err != nil {
		return err
	}
	if err := verifyDecision(docsEvents, docsDecisionID, "ci-workflow-edits", "approved", true, "pass", "success"); err != nil {
		return err
	}
	n.Detail("Decision %s is approved; the signer posted success.", docsDecisionID)
	n.Trail(docsEvents, docsHead)

	*currentStep = "clean PR: verify check run"
	run2, err := waitCheckRun(ctx, world.Checks, Org, Repo, docsHead, docsDecisionID, "success", 20*time.Second)
	if err != nil {
		return err
	}
	n.CheckRun(docsHead, run2.Status, run2.ConclusionValue(), run2.ExternalIDValue())

	*currentStep = "clean PR: verify merge"
	status2, mergeSHA, body2, err := world.Person.MergePR(ctx, Org, Repo, pr2)
	if err != nil {
		return err
	}
	if status2 != 200 || mergeSHA == "" {
		return fmt.Errorf("merge of clean PR #%d returned HTTP %d, want 200 with a merge commit: %s", pr2, status2, body2)
	}
	mainFinal, err := world.Person.GetBranchSHA(ctx, Org, Repo, "main")
	if err != nil {
		return err
	}
	if mainFinal != mergeSHA {
		return fmt.Errorf("main after merge = %s, want merge commit %s", mainFinal, mergeSHA)
	}
	n.MergeMerged(pr2, status2, mergeSHA)

	*currentStep = "audit verify"
	n.Step(7, "Verify the event log with mc audit verify and summarize")
	var auditOut, auditErr bytes.Buffer
	code := audit.Run(ctx, []string{"--org", Org, "--dsn", stack.DatabaseURL}, &auditOut, &auditErr)
	if code != 0 {
		return fmt.Errorf("mc audit verify exit %d: %s %s", code, strings.TrimSpace(auditOut.String()), strings.TrimSpace(auditErr.String()))
	}
	auditLine := strings.TrimSpace(auditOut.String())
	if !strings.Contains(auditLine, `ok org="`+Org+`"`) {
		return fmt.Errorf("mc audit verify output = %q, want ok org=%s", auditLine, Org)
	}
	n.Audit(auditLine)
	n.EventCounts(stream.Snapshot())
	return nil
}

func waitDecision(ctx context.Context, stream *EventStream, head string, timeout time.Duration) (string, []apigen.EventRecord, error) {
	evs, err := stream.Wait(ctx, timeout, "decision for head "+ShortSHA(head), func(evs []apigen.EventRecord) bool {
		open := DecisionOpenedForHead(evs, head)
		if open == nil {
			return false
		}
		id := open.Subject
		if id == "" {
			id = payloadString(*open, "decision_id")
		}
		if id == "" {
			return false
		}
		return DecisionRecordedForID(evs, id) != nil && SignerSettledForID(evs, id) != nil
	})
	if err != nil {
		return "", nil, err
	}
	open := DecisionOpenedForHead(evs, head)
	if open == nil {
		return "", nil, fmt.Errorf("no decision.opened event for head %s", ShortSHA(head))
	}
	decisionID := open.Subject
	if decisionID == "" {
		decisionID = payloadString(*open, "decision_id")
	}
	if decisionID == "" {
		return "", nil, fmt.Errorf("decision.opened for head %s has no decision id", ShortSHA(head))
	}
	return decisionID, evs, nil
}

func verifyDecision(events []apigen.EventRecord, decisionID, check, wantOutcome string, wantPasses bool, wantVerdict, wantConclusion string) error {
	rec := DecisionRecordedForID(events, decisionID)
	if rec == nil {
		return fmt.Errorf("no decision.recorded event for %s", ShortSHA(decisionID))
	}
	outcome := payloadString(*rec, "outcome")
	passes, havePasses := payloadBool(*rec, "passes")
	if outcome != wantOutcome || !havePasses || passes != wantPasses {
		return fmt.Errorf("decision %s recorded outcome=%q passes=%v, want outcome=%q passes=%v", ShortSHA(decisionID), outcome, passes, wantOutcome, wantPasses)
	}
	set := SignerSettledForID(events, decisionID)
	if set == nil {
		return fmt.Errorf("no signer.settled event for %s", ShortSHA(decisionID))
	}
	if conclusion := payloadString(*set, "conclusion"); conclusion != wantConclusion {
		return fmt.Errorf("signer.settled for %s conclusion = %q, want %q", ShortSHA(decisionID), conclusion, wantConclusion)
	}
	verdict := VerdictForCheck(events, decisionID, check)
	if verdict == nil {
		return fmt.Errorf("no verdict.recorded for check %s on %s", check, ShortSHA(decisionID))
	}
	if kind := payloadString(*verdict, "kind"); kind != wantVerdict {
		return fmt.Errorf("verdict for %s = %q, want %q", check, kind, wantVerdict)
	}
	run := RunForCheck(events, decisionID, check)
	if run == nil {
		return fmt.Errorf("no run.recorded for check %s on %s", check, ShortSHA(decisionID))
	}
	if outcome := payloadString(*run, "outcome"); outcome != wantVerdict {
		return fmt.Errorf("run outcome for %s = %q, want %q", check, outcome, wantVerdict)
	}
	return nil
}

func waitCheckRun(ctx context.Context, client *PersonClient, owner, repo, head, decisionID, wantConclusion string, timeout time.Duration) (CheckRun, error) {
	deadline := time.Now().Add(timeout)
	for {
		runs, err := client.ListCheckRuns(ctx, owner, repo, head)
		if err != nil {
			return CheckRun{}, err
		}
		context := checkname.ContextFor("main")
		for _, run := range runs {
			if run.Name != context {
				continue
			}
			conclusion := run.ConclusionValue()
			if conclusion == "neutral" {
				return CheckRun{}, fmt.Errorf("%s check run on %s posted neutral", context, ShortSHA(head))
			}
			if run.Status != "completed" {
				continue
			}
			if conclusion != wantConclusion {
				return CheckRun{}, fmt.Errorf("%s check run on %s is completed/%s, want completed/%s", context, ShortSHA(head), conclusion, wantConclusion)
			}
			if run.ExternalIDValue() != decisionID {
				return CheckRun{}, fmt.Errorf("%s check run on %s has external_id %q, want %q", context, ShortSHA(head), run.ExternalIDValue(), decisionID)
			}
			if run.HeadSHA != head {
				return CheckRun{}, fmt.Errorf("%s check run head = %q, want %q", context, run.HeadSHA, head)
			}
			return run, nil
		}
		if time.Now().After(deadline) {
			return CheckRun{}, fmt.Errorf("timed out waiting for completed/%s %s check run on %s", wantConclusion, checkname.ContextFor("main"), ShortSHA(head))
		}
		select {
		case <-ctx.Done():
			return CheckRun{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
