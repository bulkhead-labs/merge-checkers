package flow_test

import (
	"context"
	"errors"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func TestS_22_6_CheckRunMapping(t *testing.T) {
	type verdictSpec struct {
		check    string
		kind     engine.VerdictKind
		decision string // empty means the real decision id
	}
	cases := []struct {
		name       string
		policy     func() engine.Policy
		verdicts   []verdictSpec
		wantConcl  string
		wantTitle  string
		wantMerged bool
		tamper     bool
	}{
		{
			name:       "approved",
			policy:     func() engine.Policy { return checks.M1Policy([]string{"alice"}, []string{"acme/app"}) },
			verdicts:   []verdictSpec{{check: "ci-workflow-edits", kind: engine.VerdictPass}},
			wantConcl:  "success",
			wantTitle:  "Approved",
			wantMerged: true,
		},
		{
			name:      "held-by-deny",
			policy:    func() engine.Policy { return checks.M1Policy([]string{"alice"}, []string{"acme/app"}) },
			verdicts:  []verdictSpec{{check: "ci-workflow-edits", kind: engine.VerdictDeny}},
			wantConcl: "failure",
			wantTitle: "Held",
		},
		{
			name:      "held-by-error",
			policy:    func() engine.Policy { return checks.M1Policy([]string{"alice"}, []string{"acme/app"}) },
			verdicts:  []verdictSpec{{check: "ci-workflow-edits", kind: engine.VerdictError}},
			wantConcl: "failure",
			wantTitle: "Held",
		},
		{
			name:      "pending",
			policy:    func() engine.Policy { return checks.M1Policy([]string{"alice"}, []string{"acme/app"}) },
			wantConcl: "failure",
			wantTitle: "Pending",
		},
		{
			name: "needs-person",
			policy: func() engine.Policy {
				p := engine.DefaultPolicy([]engine.Check{
					{ID: "check-a", Mode: engine.ModeRequired},
					{ID: "check-b", Mode: engine.ModeRequired},
				})
				p.Release.Approvers = []string{"alice"}
				p.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {".github/workflows"}}
				p.Repos = []string{"acme/app"}
				return p
			},
			verdicts: []verdictSpec{
				{check: "check-a", kind: engine.VerdictPass},
				{check: "check-b", kind: engine.VerdictGrey},
			},
			wantConcl: "failure",
			wantTitle: "Needs a person",
		},
		{
			name:      "invalid",
			policy:    func() engine.Policy { return checks.M1Policy([]string{"alice"}, []string{"acme/app"}) },
			verdicts:  []verdictSpec{{check: "ci-workflow-edits", kind: engine.VerdictPass, decision: strings.Repeat("0", 64)}},
			wantConcl: "failure",
			wantTitle: "Error",
		},
		{
			name:      "recompute-error",
			policy:    func() engine.Policy { return checks.M1Policy([]string{"alice"}, []string{"acme/app"}) },
			verdicts:  []verdictSpec{{check: "ci-workflow-edits", kind: engine.VerdictPass}},
			wantConcl: "failure",
			wantTitle: "Error",
			tamper:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, flowOptions{startQueues: false})
			p := tc.policy()
			hash := engine.HashPolicy(p)
			seeded := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
			if hash != engine.HashPolicy(seeded) {
				e.appendPolicy(p)
			}
			pr, head, _ := e.createPR(map[string]any{"docs/readme.md": "doc\n"}, tc.name)
			e.waitEvents("snapshot logged", func(evs []eventRow) bool {
				return hasEvent(evs, facts.TypePRSnapshot)
			})
			key := engine.Key{Org: "acme", Repo: "app", Head: head, Base: e.baseSHA, BaseRef: "main", PolicyHash: hash}
			decisionID := engine.DecisionID(key)
			ctx := context.Background()
			if len(tc.verdicts) > 0 {
				tx, err := e.appPool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				drafts := make([]events.Draft, 0, len(tc.verdicts))
				for _, v := range tc.verdicts {
					dec := v.decision
					if dec == "" {
						dec = decisionID
					}
					drafts = append(drafts, events.Draft{
						Type: facts.TypeVerdictRecorded, Actor: "worker", Subject: decisionID,
						Payload: engine.Verdict{
							Check: v.check, Decision: dec, Kind: v.kind,
							At: time.Now().Unix(), Run: "run-" + v.check,
						},
					})
				}
				if _, err := events.NewLog().Append(ctx, tx, e.org, drafts...); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if tc.tamper {
				if _, err := e.adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
					t.Fatal(err)
				}
				var seq int64
				if err := e.adminPool.QueryRow(ctx, `
					SELECT seq FROM public.events WHERE org_id='acme' AND type='policy.version' ORDER BY seq DESC LIMIT 1`).Scan(&seq); err != nil {
					t.Fatal(err)
				}
				if _, err := e.adminPool.Exec(ctx, `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND seq=$1`, seq); err != nil {
					t.Fatal(err)
				}
			}
			req := signer.SettleRequest{
				Org: "acme", Repo: "app", PR: int64(pr), Head: head, Base: e.baseSHA, BaseRef: "main",
				PolicyHash: hash, DecisionID: decisionID,
			}
			resp, err := e.signerClient.Settle(ctx, req)
			if tc.tamper {
				var apiErr *signer.APIError
				if !errors.As(err, &apiErr) || apiErr.Code != "recompute_error" {
					t.Fatalf("recompute-error settle error = %v, want recompute_error", err)
				}
			} else if err != nil {
				t.Fatalf("Settle: %v", err)
			}
			if !tc.tamper && resp.Conclusion != tc.wantConcl {
				t.Errorf("conclusion = %q, want %q", resp.Conclusion, tc.wantConcl)
			}
			var matched bool
			for _, run := range e.runs(head, true) {
				if run.GetConclusion() == "neutral" {
					t.Errorf("check run posted neutral")
				}
				if run.GetName() == checkname.ContextFor("main") && run.GetExternalID() == decisionID {
					if run.GetStatus() == "completed" && run.GetConclusion() == tc.wantConcl &&
						titleMatches(run.GetOutput().GetTitle(), tc.wantTitle) {
						matched = true
					}
				}
			}
			if !matched {
				t.Fatalf("no completed %s/%s check run for decision %s", tc.wantConcl, tc.wantTitle, decisionID)
			}
			_, respMerge, mergeErr := e.merge("alice", pr)
			if tc.wantMerged {
				if mergeErr != nil {
					t.Fatalf("merge after Approved refused: %v", mergeErr)
				}
				if respMerge == nil || respMerge.StatusCode != http.StatusOK {
					t.Errorf("merge status = %v, want 200", respMerge)
				}
			} else {
				if mergeErr == nil {
					t.Fatalf("merge succeeded despite %s decision", tc.name)
				}
				if respMerge != nil && respMerge.StatusCode == http.StatusOK {
					t.Errorf("merge status = %d, want refused", respMerge.StatusCode)
				}
			}
		})
	}
}
