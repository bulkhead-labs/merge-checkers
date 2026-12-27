package httpapi_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
)

func httpProjectors() []events.Projector {
	ps := append(flow.Projectors(), api.TokenProjector{})
	return append(ps, release.Projectors()...)
}

func appendHTTPApp(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, drafts ...events.Draft) []events.Event {
	t.Helper()
	log := events.NewLog(httpProjectors()...)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit append: %v", err)
	}
	return evs
}

func seedHTTPPolicy(t *testing.T, ctx context.Context, appPool *pgxpool.Pool, org string) (engine.Policy, string) {
	t.Helper()
	p := checks.M1Policy([]string{"alice"}, []string{org + "/app"})
	hash := engine.HashPolicy(p)
	appendHTTPApp(t, ctx, appPool, org, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "init",
		Subject: hash,
		Payload: facts.PolicyVersion{Policy: p},
	})
	return p, hash
}

type httpDecisionOpts struct {
	Org                string
	Repo               string
	PR                 int64
	Head               string
	Base               string
	Policy             engine.Policy
	PolicyHash         string
	Path               string
	Outcome            engine.Outcome
	VerdictKind        engine.VerdictKind
	VerdictAt          int64
	Recorded           bool
	Settle             bool
	Conclusion         string
	CheckRunID         int64
	Reasons            []engine.Reason
	Provider           string
	Model              string
	SkipVerdict        bool
	Initiators         []int64
	InitiatorsComplete bool
	InputHash          string
	OutputDigest       string
	Title              string
}

func seedHTTPDecision(t *testing.T, ctx context.Context, appPool, signerPool *pgxpool.Pool, opts httpDecisionOpts) (decisionID string) {
	t.Helper()
	const checkID = "ci-workflow-edits"
	if opts.Org == "" {
		opts.Org = "acme"
	}
	if opts.Repo == "" {
		opts.Repo = "app"
	}
	if opts.PR == 0 {
		opts.PR = 1
	}
	if opts.Base == "" {
		opts.Base = strings.Repeat("b", 40)
	}
	if opts.Head == "" {
		opts.Head = fmt.Sprintf("%040x", opts.PR)
	}
	if opts.PolicyHash == "" {
		opts.PolicyHash = engine.HashPolicy(opts.Policy)
	}
	if opts.Path == "" {
		opts.Path = "docs/readme.md"
	}
	if opts.VerdictAt == 0 {
		opts.VerdictAt = 100
	}
	if opts.Initiators == nil {
		opts.Initiators = []int64{101}
	}
	inputHash := opts.InputHash
	if inputHash == "" {
		title := opts.Title
		if title == "" {
			title = fmt.Sprintf("PR %d", opts.PR)
		}
		hash, err := apitest.PutPRInput(ctx, appPool, opts.Org, facts.PRInput{
			Repo: opts.Repo, PR: opts.PR, Head: opts.Head, Base: opts.Base, Complete: true, Readable: true,
		}, title, "Body.")
		if err != nil {
			t.Fatalf("PutPRInput: %v", err)
		}
		inputHash = hash
	}
	key := engine.Key{Org: opts.Org, Repo: opts.Repo, Head: opts.Head, Base: opts.Base, PolicyHash: opts.PolicyHash, BaseRef: "main"}
	decisionID = engine.DecisionID(key)

	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(httpProjectors()...)
	snapEvs, err := log.Append(ctx, tx, opts.Org,
		events.Draft{
			Type:    facts.TypePRSnapshot,
			Actor:   "ingest",
			Subject: fmt.Sprintf("%s#%d", opts.Repo, opts.PR),
			Payload: facts.PRSnapshot{
				Repo: opts.Repo, PR: opts.PR, Head: opts.Head, Base: opts.Base,
				Entries:            []facts.SnapshotEntry{{Status: "modified", Path: opts.Path}},
				Links:              []facts.SnapshotLink{},
				Complete:           true,
				Initiators:         opts.Initiators,
				InitiatorsComplete: opts.InitiatorsComplete,
				BaseRef:            "main",
			},
		},
		events.Draft{
			Type:    facts.TypePRInput,
			Actor:   "ingest",
			Subject: fmt.Sprintf("%s#%d", opts.Repo, opts.PR),
			Payload: facts.PRInput{
				Repo: opts.Repo, PR: opts.PR, Head: opts.Head, Base: opts.Base,
				InputHash: inputHash, Complete: true, Readable: true, Reasons: []string{},
				BaseRef: "main",
			},
		},
	)
	if err != nil {
		t.Fatalf("append snapshot/input: %v", err)
	}
	drafts := []events.Draft{{
		Type:    facts.TypeDecisionOpened,
		Actor:   flow.ActorApp,
		Subject: decisionID,
		Payload: facts.DecisionOpened{
			DecisionID:  decisionID,
			Key:         key,
			PR:          opts.PR,
			Class:       engine.ClassOrdinary,
			SnapshotSeq: snapEvs[0].Seq,
			InputHash:   inputHash,
			Checks:      []string{checkID},
		},
	}}
	runID := ""
	if !opts.SkipVerdict {
		outputDigest := opts.OutputDigest
		if outputDigest == "" {
			outputDigest = strings.Repeat("d", 64)
		}
		runID = facts.RunID(decisionID, checkID, inputHash)
		provider := opts.Provider
		if provider == "" {
			provider = "test-provider"
		}
		model := opts.Model
		if model == "" {
			model = "test-model"
		}
		drafts = append(drafts,
			events.Draft{
				Type:    facts.TypeRunRecorded,
				Actor:   "worker",
				Subject: decisionID,
				Payload: facts.RunRecorded{
					Run: runID, Decision: decisionID, Check: checkID, InputHash: inputHash,
					Attempts: 1, Outcome: opts.VerdictKind, Error: "", Provider: provider, Model: model,
					Output: outputDigest, CostMicros: 12, TokensIn: 3, TokensOut: 4, LatencyMS: 56,
				},
			},
			events.Draft{
				Type:    facts.TypeVerdictRecorded,
				Actor:   "worker",
				Subject: decisionID,
				Payload: engine.Verdict{Check: checkID, Decision: decisionID, Kind: opts.VerdictKind, At: opts.VerdictAt, Run: runID},
			},
		)
	}
	if opts.Recorded {
		reasons := opts.Reasons
		if reasons == nil {
			if opts.Outcome == engine.OutcomeApproved {
				reasons = []engine.Reason{{Code: "pass_threshold"}}
			} else {
				reasons = []engine.Reason{{Code: "deny_threshold"}}
			}
		}
		drafts = append(drafts, events.Draft{
			Type:    facts.TypeDecisionRecorded,
			Actor:   flow.ActorApp,
			Subject: decisionID,
			Payload: facts.DecisionRecorded{
				DecisionID: decisionID,
				Class:      engine.ClassOrdinary,
				Outcome:    opts.Outcome,
				Valid:      true,
				Complete:   true,
				Passes:     opts.Outcome == engine.OutcomeApproved,
				Reasons:    reasons,
			},
		})
	}
	if _, err := log.Append(ctx, tx, opts.Org, drafts...); err != nil {
		t.Fatalf("append decision drafts: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit decision seed: %v", err)
	}
	if opts.Settle {
		if signerPool == nil {
			t.Fatal("seedHTTPDecision: Settle requires signerPool")
		}
		conclusion := opts.Conclusion
		if conclusion == "" {
			if opts.Outcome == engine.OutcomeApproved {
				conclusion = "success"
			} else {
				conclusion = "failure"
			}
		}
		checkRunID := opts.CheckRunID
		if checkRunID == 0 {
			checkRunID = 123
		}
		reasons := opts.Reasons
		if reasons == nil {
			reasons = []engine.Reason{{Code: "deny_threshold"}}
		}
		stx, err := signerPool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin signer event: %v", err)
		}
		if _, err := events.NewLog().Append(ctx, stx, opts.Org, events.Draft{
			Type:    facts.TypeSignerSettled,
			Actor:   "signer",
			Subject: decisionID,
			Payload: facts.SettledFact{
				DecisionID: decisionID,
				Key:        key,
				Class:      engine.ClassOrdinary,
				Outcome:    opts.Outcome,
				Passes:     opts.Outcome == engine.OutcomeApproved,
				Conclusion: conclusion,
				CheckRunID: checkRunID,
				Reasons:    reasons,
			},
		}); err != nil {
			_ = stx.Rollback(ctx)
			t.Fatalf("append signer.settled: %v", err)
		}
		if err := stx.Commit(ctx); err != nil {
			t.Fatalf("commit signer.settled: %v", err)
		}
	}
	return decisionID
}
