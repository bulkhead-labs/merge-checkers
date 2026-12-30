package api_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func apiProjectors() []events.Projector {
	return append(flow.Projectors(), api.TokenProjector{})
}

func appendAPIApp(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, drafts ...events.Draft) []events.Event {
	t.Helper()
	log := events.NewLog(apiProjectors()...)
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

func seedAPIPolicy(t *testing.T, ctx context.Context, appPool *pgxpool.Pool, org string) (engine.Policy, string) {
	t.Helper()
	p := checks.M1Policy([]string{"alice"}, []string{org + "/app", org + "/other"})
	hash := engine.HashPolicy(p)
	if hash == "" {
		t.Fatal("HashPolicy returned empty")
	}
	appendAPIApp(t, ctx, appPool, org, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "init",
		Subject: hash,
		Payload: facts.PolicyVersion{Policy: p},
	})
	return p, hash
}

func seedSnapshotInput(t *testing.T, ctx context.Context, appPool *pgxpool.Pool, org, repo string, pr int64, head, base, inputHash string, complete bool, entries []facts.SnapshotEntry) {
	t.Helper()
	if entries == nil {
		entries = []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}}
	}
	reasons := []string{}
	appendAPIApp(t, ctx, appPool, org,
		events.Draft{
			Type:    facts.TypePRSnapshot,
			Actor:   "ingest",
			Subject: fmt.Sprintf("%s#%d", repo, pr),
			Payload: facts.PRSnapshot{
				Repo:       repo,
				PR:         pr,
				Head:       head,
				Base:       base,
				Entries:    entries,
				Links:      []facts.SnapshotLink{},
				Complete:   complete,
				Initiators: []int64{101},
				BaseRef:    "main",
			},
		},
		events.Draft{
			Type:    facts.TypePRInput,
			Actor:   "ingest",
			Subject: fmt.Sprintf("%s#%d", repo, pr),
			Payload: facts.PRInput{
				Repo:      repo,
				PR:        pr,
				Head:      head,
				Base:      base,
				InputHash: inputHash,
				Complete:  complete,
				Readable:  true,
				Reasons:   reasons,
				BaseRef:   "main",
			},
		},
	)
}

type decisionSeed struct {
	Org          string
	Repo         string
	PR           int64
	Head         string
	Base         string
	Policy       engine.Policy
	PolicyHash   string
	InputHash    string
	SnapshotHead string
	SnapshotBase string
	Incomplete   bool
	Class        engine.ChangeClass
	Outcome      engine.Outcome
	Reasons      []engine.Reason
	VerdictKind  engine.VerdictKind
	SkipVerdict  bool
	SkipRecorded bool
	Settle       bool
	Conclusion   string
	CheckRunID   int64
	Provider     string
	Model        string
	OutputDigest string
	NotReadable  bool
	Title        string
	// Released records passes=true on a held or pending decision.
	Released   bool
	Initiators []int64
	// InitiatorsComplete records that the snapshot lists everyone who worked
	// on the PR.
	InitiatorsComplete bool
	VerdictAt          int64
	// BaseRef is main by default. NoBaseRef leaves it out, as before #187.
	BaseRef   string
	NoBaseRef bool
}

func seedDecision(t *testing.T, ctx context.Context, appPool, signerPool *pgxpool.Pool, opts decisionSeed) (decisionID, runID, inputHash string, snapshotSeq int64) {
	t.Helper()
	const checkID = "ci-workflow-edits"
	if opts.Org == "" {
		opts.Org = "acme"
	}
	if opts.Repo == "" {
		opts.Repo = "app"
	}
	if opts.Base == "" {
		opts.Base = strings.Repeat("b", 40)
	}
	if opts.Head == "" {
		opts.Head = fmt.Sprintf("%040x", opts.PR)
	}
	if opts.SnapshotHead == "" {
		opts.SnapshotHead = opts.Head
	}
	if opts.SnapshotBase == "" {
		opts.SnapshotBase = opts.Base
	}
	if opts.InputHash == "" {
		if opts.Title == "" {
			opts.Title = fmt.Sprintf("PR %d", opts.PR)
		}
		hash, err := apitest.PutPRInput(ctx, appPool, opts.Org, facts.PRInput{
			Repo: opts.Repo, PR: opts.PR, Head: opts.SnapshotHead, Base: opts.SnapshotBase,
			Complete: !opts.Incomplete, Readable: !opts.NotReadable,
		}, opts.Title, "Body.")
		if err != nil {
			t.Fatalf("PutPRInput: %v", err)
		}
		opts.InputHash = hash
	}
	inputHash = opts.InputHash
	if opts.Initiators == nil {
		opts.Initiators = []int64{101}
	}
	if opts.VerdictAt == 0 {
		opts.VerdictAt = 100
	}
	if opts.PolicyHash == "" {
		opts.PolicyHash = engine.HashPolicy(opts.Policy)
	}
	if opts.Class == "" {
		opts.Class = engine.ClassOrdinary
	}
	if opts.BaseRef == "" && !opts.NoBaseRef {
		opts.BaseRef = "main"
	}
	key := engine.Key{Org: opts.Org, Repo: opts.Repo, Head: opts.Head, Base: opts.Base, PolicyHash: opts.PolicyHash, BaseRef: opts.BaseRef}
	decisionID = engine.DecisionID(key)
	if decisionID == "" {
		t.Fatal("DecisionID empty")
	}
	entries := []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}}
	if opts.Incomplete {
		entries = []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}}
	}
	complete := !opts.Incomplete
	reasons := []string{}

	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed decision: %v", err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(apiProjectors()...)
	snapEvs, err := log.Append(ctx, tx, opts.Org,
		events.Draft{
			Type:    facts.TypePRSnapshot,
			Actor:   "ingest",
			Subject: fmt.Sprintf("%s#%d", opts.Repo, opts.PR),
			Payload: facts.PRSnapshot{
				Repo:               opts.Repo,
				PR:                 opts.PR,
				Head:               opts.SnapshotHead,
				Base:               opts.SnapshotBase,
				Entries:            entries,
				Links:              []facts.SnapshotLink{},
				Complete:           complete,
				Initiators:         opts.Initiators,
				InitiatorsComplete: opts.InitiatorsComplete,
				BaseRef:            opts.BaseRef,
			},
		},
		events.Draft{
			Type:    facts.TypePRInput,
			Actor:   "ingest",
			Subject: fmt.Sprintf("%s#%d", opts.Repo, opts.PR),
			Payload: facts.PRInput{
				Repo:      opts.Repo,
				PR:        opts.PR,
				Head:      opts.SnapshotHead,
				Base:      opts.SnapshotBase,
				InputHash: inputHash,
				Complete:  complete,
				Readable:  !opts.NotReadable,
				Reasons:   reasons,
				BaseRef:   opts.BaseRef,
			},
		},
	)
	if err != nil {
		t.Fatalf("append snapshot/input: %v", err)
	}
	snapshotSeq = snapEvs[0].Seq
	drafts := []events.Draft{{
		Type:    facts.TypeDecisionOpened,
		Actor:   flow.ActorApp,
		Subject: decisionID,
		Payload: facts.DecisionOpened{
			DecisionID:  decisionID,
			Key:         key,
			PR:          opts.PR,
			Class:       opts.Class,
			SnapshotSeq: snapshotSeq,
			InputHash:   inputHash,
			Checks:      []string{checkID},
		},
	}}
	verdicts := []engine.Verdict{}
	if !opts.SkipVerdict {
		runID = facts.RunID(decisionID, checkID, inputHash)
		provider := opts.Provider
		if provider == "" {
			provider = "test-provider"
		}
		model := opts.Model
		if model == "" {
			model = "test-model"
		}
		outputDigest := opts.OutputDigest
		if outputDigest == "" {
			outputDigest = strings.Repeat("d", 64)
		}
		drafts = append(drafts,
			events.Draft{
				Type:    facts.TypeRunRecorded,
				Actor:   "worker",
				Subject: decisionID,
				Payload: facts.RunRecorded{
					Run:        runID,
					Decision:   decisionID,
					Check:      checkID,
					InputHash:  inputHash,
					Attempts:   1,
					Outcome:    opts.VerdictKind,
					Error:      "",
					Provider:   provider,
					Model:      model,
					Output:     outputDigest,
					CostMicros: 12,
					TokensIn:   3,
					TokensOut:  4,
					LatencyMS:  56,
				},
			},
			events.Draft{
				Type:    facts.TypeVerdictRecorded,
				Actor:   "worker",
				Subject: decisionID,
				Payload: engine.Verdict{
					Check:    checkID,
					Decision: decisionID,
					Kind:     opts.VerdictKind,
					At:       opts.VerdictAt,
					Run:      runID,
				},
			},
		)
		verdicts = append(verdicts, engine.Verdict{Check: checkID, Decision: decisionID, Kind: opts.VerdictKind, At: opts.VerdictAt, Run: runID})
	}
	if !opts.SkipRecorded {
		r := opts.Reasons
		if r == nil {
			switch opts.Outcome {
			case engine.OutcomeApproved:
				r = []engine.Reason{{Code: "pass_threshold"}}
			case engine.OutcomePending:
				r = []engine.Reason{{Code: "needs_person"}}
			default:
				r = []engine.Reason{{Code: "deny_threshold"}}
			}
		}
		drafts = append(drafts, events.Draft{
			Type:    facts.TypeDecisionRecorded,
			Actor:   flow.ActorApp,
			Subject: decisionID,
			Payload: facts.DecisionRecorded{
				DecisionID: decisionID,
				Class:      opts.Class,
				Outcome:    opts.Outcome,
				Valid:      true,
				Complete:   true,
				Passes:     opts.Outcome == engine.OutcomeApproved || opts.Released,
				Reasons:    r,
			},
		})
	}
	if _, err := log.Append(ctx, tx, opts.Org, drafts...); err != nil {
		t.Fatalf("append decision events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit decision seed: %v", err)
	}

	if opts.Settle {
		if signerPool == nil {
			t.Fatal("seedDecision: Settle requires signerPool")
		}
		reasonsForSettle := opts.Reasons
		if reasonsForSettle == nil {
			if opts.Outcome == engine.OutcomeApproved {
				reasonsForSettle = []engine.Reason{{Code: "pass_threshold"}}
			} else {
				reasonsForSettle = []engine.Reason{{Code: "deny_threshold"}}
			}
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
		stx, err := signerPool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin signer settled: %v", err)
		}
		if _, err := events.NewLog().Append(ctx, stx, opts.Org, events.Draft{
			Type:    facts.TypeSignerSettled,
			Actor:   "signer",
			Subject: decisionID,
			Payload: facts.SettledFact{
				DecisionID: decisionID,
				Key:        key,
				Class:      opts.Class,
				Outcome:    opts.Outcome,
				Passes:     opts.Outcome == engine.OutcomeApproved,
				Conclusion: conclusion,
				CheckRunID: checkRunID,
				Reasons:    reasonsForSettle,
			},
		}); err != nil {
			_ = stx.Rollback(ctx)
			t.Fatalf("append signer.settled: %v", err)
		}
		if err := stx.Commit(ctx); err != nil {
			t.Fatalf("commit signer.settled: %v", err)
		}
	}
	return decisionID, runID, inputHash, snapshotSeq
}

func testBlobs(t *testing.T, app *pgxpool.Pool) *pgblob.Store {
	t.Helper()
	blobs, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	return blobs
}

func issueAndAuth(t *testing.T, ctx context.Context, appPool *pgxpool.Pool, org string, scope api.Scope) (string, api.Principal) {
	t.Helper()
	token, err := apitest.IssueToken(ctx, appPool, org, scope, "tester", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	p, err := api.NewAuthenticator(appPool).Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return token, p
}

func TestS_36_2_PagingFiltersAndCursors(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	_, p := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: testBlobs(t, app)})

	const total = 120
	for i := 1; i <= total; i++ {
		head := fmt.Sprintf("%040x", i)
		opts := decisionSeed{
			Org: "acme", Repo: "app", PR: int64(i), Head: head,
			Policy: policy, PolicyHash: policyHash,
		}
		switch i % 3 {
		case 0:
			opts.Outcome = engine.OutcomeApproved
			opts.VerdictKind = engine.VerdictPass
		case 1:
			opts.Outcome = engine.OutcomeHeld
			opts.VerdictKind = engine.VerdictDeny
		default:
			opts.SkipVerdict = true
			opts.SkipRecorded = true
		}
		seedDecision(t, ctx, app, signer, opts)
	}
	// Two PRs in another repo.
	for i := 1; i <= 2; i++ {
		head := fmt.Sprintf("%040x", 1000+i)
		opts := decisionSeed{Org: "acme", Repo: "other", PR: int64(i), Head: head, Policy: policy, PolicyHash: policyHash, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny}
		if i == 2 {
			opts.Outcome = engine.OutcomeApproved
			opts.VerdictKind = engine.VerdictPass
		}
		seedDecision(t, ctx, app, signer, opts)
	}

	// Page over the 120 app PRs at limit 50: no duplicates or gaps, order
	// kept, next_cursor null on the last page.
	seen := map[int64]bool{}
	var nums []int64
	var lastOpened int64
	pages := 0
	cursor := ""
	for {
		list, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50, Cursor: cursor, Repo: "app"})
		if err != nil {
			t.Fatalf("ListPRs page %d: %v", pages, err)
		}
		pages++
		for _, item := range list.Items {
			if item.Owner != "acme" || item.Repo != "app" {
				t.Errorf("item = %+v", item)
			}
			if seen[item.Number] {
				t.Errorf("duplicate PR %d", item.Number)
			}
			seen[item.Number] = true
			nums = append(nums, item.Number)
			if lastOpened != 0 && item.Decision.OpenedSeq >= lastOpened {
				t.Errorf("opened_seq %d not strictly descending after %d", item.Decision.OpenedSeq, lastOpened)
			}
			lastOpened = item.Decision.OpenedSeq
			if i := len(nums); item.Number != int64(total-i+1) {
				t.Errorf("item[%d] PR = %d, want %d (newest first)", i-1, item.Number, total-i+1)
			}
		}
		if list.NextCursor == nil {
			break
		}
		cursor = *list.NextCursor
		if pages > 10 {
			t.Fatal("paging did not terminate")
		}
	}
	if pages != 3 {
		t.Errorf("pages = %d, want 3", pages)
	}
	if len(nums) != total {
		t.Errorf("collected %d PRs, want %d", len(nums), total)
	}

	// Filters: status and repo.
	for status, want := range map[string]int{"held": 40, "approved": 40, "deciding": 40} {
		list, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 100, Repo: "app", Status: status})
		if err != nil {
			t.Fatalf("ListPRs status %s: %v", status, err)
		}
		if len(list.Items) != want {
			t.Errorf("status %s count = %d, want %d", status, len(list.Items), want)
		}
		for _, item := range list.Items {
			if string(item.Decision.Status) != status {
				t.Errorf("status filter %s returned %s", status, item.Decision.Status)
			}
		}
		if list.NextCursor != nil {
			t.Errorf("status %s limit 100 should fit in one page", status)
		}
	}
	other, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50, Repo: "OTHER"})
	if err != nil {
		t.Fatalf("ListPRs repo OTHER: %v", err)
	}
	if len(other.Items) != 2 || other.Items[0].Repo != "other" {
		t.Errorf("repo filter other = %+v", other)
	}
	all, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50})
	if err != nil {
		t.Fatalf("ListPRs all page 1: %v", err)
	}
	if len(all.Items) != 50 || all.NextCursor == nil {
		t.Errorf("default list page len=%d next=%v", len(all.Items), all.NextCursor)
	}

	// Bad limits and filters.
	for _, lp := range []api.ListPRsParams{
		{Limit: 0}, {Limit: 101}, {Limit: 50, Repo: "bad/repo"}, {Limit: 50, Status: "nope"},
	} {
		if _, err := svc.ListPRs(ctx, p, lp); !errors.Is(err, api.ErrInvalidParameter) {
			t.Errorf("ListPRs(%+v) = %v, want ErrInvalidParameter", lp, err)
		}
	}

	// Malformed cursors: bad base64, wrong prefix, leading zero, zero,
	// overflow. All are invalid_cursor.
	raw := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	cursors := []string{
		"!!!",
		raw("prs.v2.5"),
		raw("prs.v1.05"),
		raw("prs.v1.0"),
		raw("prs.v1.999999999999999999999999"),
		raw("prs.v1.-1"),
		raw("prs.v1."),
		base64.URLEncoding.EncodeToString([]byte("prs.v1.5")),
	}
	for _, c := range cursors {
		if _, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50, Cursor: c}); !errors.Is(err, api.ErrInvalidCursor) {
			t.Errorf("cursor %q = %v, want ErrInvalidCursor", c, err)
		}
	}
	// A valid cursor decodes and pages keyset opened_seq < cursor.
	validCursor := raw("prs.v1.5")
	page, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50, Cursor: validCursor, Repo: "app"})
	if err != nil {
		t.Fatalf("valid cursor: %v", err)
	}
	for _, item := range page.Items {
		if item.Decision.OpenedSeq >= 5 {
			t.Errorf("cursor prs.v1.5 returned opened_seq %d", item.Decision.OpenedSeq)
		}
	}
}

func TestS_36_2_PRDetailAndDecision(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	_, p := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	svc := api.NewService(app)

	head := strings.Repeat("1", 40)
	base := strings.Repeat("2", 40)
	customReasons := []engine.Reason{
		{Code: "deny_threshold"},
		{Code: "check_error", Subject: "ci-workflow-edits", Run: "run-with-reason"},
	}
	decID, runID, inputHash, snapSeq := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 7, Head: head, Base: base,
		Policy: policy, PolicyHash: policyHash, Outcome: engine.OutcomeHeld,
		VerdictKind: engine.VerdictDeny, Reasons: customReasons,
		Settle: true, Conclusion: "failure", CheckRunID: 4242,
	})
	full, err := svc.GetDecision(ctx, p, decID)
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if full.DecisionId != decID || full.Repo != "app" || full.Number != 7 ||
		full.HeadSha != head || full.BaseSha != base || full.PolicyHash != policyHash ||
		full.Class != apigen.DecisionClassOrdinary || full.Status != apigen.DecisionStatusHeld ||
		!full.Complete || !full.Valid || full.InputHash != inputHash || full.SnapshotSeq != snapSeq {
		t.Errorf("decision fields = %+v", full)
	}
	if full.RecordedSeq == nil || full.Passes == nil || *full.Passes {
		t.Errorf("recorded_seq=%v passes=%v, want recorded and false", full.RecordedSeq, full.Passes)
	}
	if full.Reasons == nil || len(*full.Reasons) != 2 || (*full.Reasons)[0].Code != "deny_threshold" ||
		(*full.Reasons)[1].Code != "check_error" || (*full.Reasons)[1].Subject == nil || *(*full.Reasons)[1].Subject != "ci-workflow-edits" ||
		(*full.Reasons)[1].Run == nil || *(*full.Reasons)[1].Run != "run-with-reason" {
		t.Errorf("reasons = %+v", full.Reasons)
	}
	if len(full.Verdicts) != 1 {
		t.Fatalf("verdicts = %+v", full.Verdicts)
	}
	v := full.Verdicts[0]
	if v.Check != "ci-workflow-edits" || v.Kind != apigen.DecisionVerdictKindDeny || v.At != 100 || v.Seq <= 0 || v.Run == nil {
		t.Errorf("verdict = %+v", v)
	}
	if v.Run.RunId != runID || v.Run.Attempts != 1 || v.Run.Outcome != apigen.DecisionRunOutcomeDeny ||
		v.Run.Error != "" || v.Run.Provider != "test-provider" || v.Run.Model != "test-model" ||
		v.Run.OutputDigest != strings.Repeat("d", 64) || v.Run.CostMicros != 12 ||
		v.Run.TokensIn != 3 || v.Run.TokensOut != 4 || v.Run.LatencyMs != 56 {
		t.Errorf("run = %+v", v.Run)
	}
	if full.Settlement == nil || full.Settlement.Conclusion != apigen.Failure || full.Settlement.CheckRunId != 4242 || full.Settlement.Seq <= 0 {
		t.Errorf("settlement = %+v", full.Settlement)
	}
	var latestSettledSeq int64
	if err := db.Pool(t).QueryRow(ctx, `SELECT max(seq) FROM public.events WHERE org_id='acme' AND type='signer.settled' AND subject=$1`, decID).Scan(&latestSettledSeq); err != nil {
		t.Fatal(err)
	}
	if full.Settlement.Seq != latestSettledSeq {
		t.Errorf("settlement seq = %d, want event seq %d", full.Settlement.Seq, latestSettledSeq)
	}

	// Detail: case-insensitive owner/repo, current true, snapshot/input/decision/history.
	detail, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "ACME", Repo: "APP", Number: 7})
	if err != nil {
		t.Fatalf("GetPR: %v", err)
	}
	if detail.Owner != "acme" || detail.Repo != "app" || detail.Number != 7 || !detail.Current {
		t.Errorf("detail header = %+v", detail)
	}
	if detail.Snapshot == nil || detail.Snapshot.Seq != snapSeq || detail.Snapshot.HeadSha != head || detail.Snapshot.BaseSha != base || !detail.Snapshot.Complete {
		t.Errorf("snapshot = %+v", detail.Snapshot)
	}
	if detail.Input == nil || detail.Input.InputHash != inputHash || !detail.Input.Readable || len(detail.Input.Reasons) != 0 {
		t.Errorf("input = %+v", detail.Input)
	}
	if detail.Decision == nil || detail.Decision.DecisionId != decID || detail.Decision.Settlement == nil {
		t.Errorf("decision = %+v", detail.Decision)
	}
	if len(detail.History) != 1 || detail.HistoryTruncated || detail.History[0].DecisionId != decID {
		t.Errorf("history = %+v truncated=%v", detail.History, detail.HistoryTruncated)
	}

	// Owner mismatch, unknown PR, unknown and cross-org decision.
	if _, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "other", Repo: "app", Number: 7}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("GetPR owner mismatch = %v, want ErrNotFound", err)
	}
	if _, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 999}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("GetPR unknown PR = %v, want ErrNotFound", err)
	}
	if _, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "bad/repo", Number: 7}); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("GetPR bad repo = %v, want ErrInvalidParameter", err)
	}
	if _, err := svc.GetDecision(ctx, p, "nothex"); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("GetDecision malformed = %v, want ErrInvalidParameter", err)
	}
	if _, err := svc.GetDecision(ctx, p, strings.Repeat("0", 64)); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("GetDecision unknown = %v, want ErrNotFound", err)
	}
	betaPolicy, betaHash := seedAPIPolicy(t, ctx, app, "beta")
	betaDec, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "beta", Repo: "app", PR: 1, Head: strings.Repeat("3", 40), Base: base,
		Policy: betaPolicy, PolicyHash: betaHash, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	if _, err := svc.GetDecision(ctx, p, betaDec); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("cross-org decision = %v, want ErrNotFound", err)
	}
	// Snapshot-only PR resolves with decision null.
	seedSnapshotInput(t, ctx, app, "acme", "app", 9, strings.Repeat("4", 40), base, strings.Repeat("c", 64), true, nil)
	snapOnly, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 9})
	if err != nil {
		t.Fatalf("GetPR snapshot-only: %v", err)
	}
	if snapOnly.Decision != nil || snapOnly.Snapshot == nil || snapOnly.Current || len(snapOnly.History) != 0 || snapOnly.HistoryTruncated {
		t.Errorf("snapshot-only detail = %+v", snapOnly)
	}
	if snapOnly.Input == nil || snapOnly.Input.InputHash != strings.Repeat("c", 64) {
		t.Errorf("snapshot-only input = %+v", snapOnly.Input)
	}

	// Deciding decision: no passes/reasons/settlement.
	decidingID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 8, Head: strings.Repeat("5", 40), Base: base,
		Policy: policy, PolicyHash: policyHash, SkipVerdict: true, SkipRecorded: true,
	})
	deciding, err := svc.GetDecision(ctx, p, decidingID)
	if err != nil {
		t.Fatalf("GetDecision deciding: %v", err)
	}
	if deciding.Status != apigen.DecisionStatusDeciding || deciding.RecordedSeq != nil ||
		deciding.Passes != nil || deciding.Reasons != nil || deciding.Settlement != nil || len(deciding.Verdicts) != 0 {
		t.Errorf("deciding decision = %+v", deciding)
	}

	// Current turns false after a new snapshot for the PR.
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type:    facts.TypePRSnapshot,
		Actor:   "ingest",
		Subject: "app#7",
		Payload: facts.PRSnapshot{
			Repo: "app", PR: 7, Head: strings.Repeat("6", 40), Base: base,
			Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
			Links:   []facts.SnapshotLink{}, Complete: true, Initiators: []int64{101},
			BaseRef: "main",
		},
	})
	afterNewSnap, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 7})
	if err != nil {
		t.Fatalf("GetPR after new snapshot: %v", err)
	}
	if afterNewSnap.Current {
		t.Errorf("current still true after a newer snapshot")
	}
	if afterNewSnap.Snapshot == nil || afterNewSnap.Snapshot.HeadSha != strings.Repeat("6", 40) {
		t.Errorf("latest snapshot = %+v", afterNewSnap.Snapshot)
	}

	// History truncates at 20 (newest first).
	var historyIDs []string
	for i := 1; i <= 21; i++ {
		id, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
			Org: "acme", Repo: "app", PR: 10, Head: fmt.Sprintf("%040x", 500+i), Base: base,
			Policy: policy, PolicyHash: policyHash, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
		})
		historyIDs = append(historyIDs, id)
	}
	histDetail, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 10})
	if err != nil {
		t.Fatalf("GetPR history: %v", err)
	}
	if len(histDetail.History) != 20 || !histDetail.HistoryTruncated {
		t.Errorf("history len=%d truncated=%v, want 20/true", len(histDetail.History), histDetail.HistoryTruncated)
	}
	if histDetail.History[0].DecisionId != historyIDs[20] || histDetail.History[19].DecisionId != historyIDs[1] {
		t.Errorf("history order = %s .. %s", histDetail.History[0].DecisionId, histDetail.History[19].DecisionId)
	}
	if histDetail.Decision == nil || histDetail.Decision.DecisionId != historyIDs[20] || !histDetail.Current {
		t.Errorf("latest decision/current = %+v current=%v", histDetail.Decision, histDetail.Current)
	}
}

func TestS_36_2_SpecOperationsMatchGeneratedAndScopes(t *testing.T) {
	doc := loadSpec(t)
	base := strings.TrimSuffix(doc.Servers[0].URL, "/")
	table := api.OperationScopes()
	specByID := map[string]struct{ method, path string }{}
	for path, item := range doc.Paths {
		for method, op := range item {
			if method != "get" && method != "post" && method != "put" && method != "patch" && method != "delete" {
				continue
			}
			specByID[op.OperationID] = struct{ method, path string }{strings.ToUpper(method), base + path}
		}
	}
	if len(table) != len(specByID) {
		t.Fatalf("credential table has %d ops, spec has %d", len(table), len(specByID))
	}
	for method, op := range table {
		spec, ok := specByID[op.ID]
		if !ok {
			t.Errorf("table[%s] names unknown operation %q", method, op.ID)
			continue
		}
		if spec.method != op.Method || spec.path != op.Path {
			t.Errorf("table[%s] = %s %s, spec has %s %s", method, op.Method, op.Path, spec.method, spec.path)
		}
		if !op.AllowsBearer() && op.BearerScope != "" {
			t.Errorf("table[%s] has bearer scope %q but does not allow bearer", method, op.BearerScope)
		}
		if op.AllowsBearer() && !op.BearerScope.Valid() {
			t.Errorf("table[%s] has invalid bearer scope %q", method, op.BearerScope)
		}
	}
}
