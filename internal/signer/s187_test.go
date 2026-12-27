package signer

import (
	"context"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func s187Key(p engine.Policy, pr int64, head, base, baseRef string) (engine.Key, string) {
	k := engine.Key{Org: "acme", Repo: "app", Head: head, Base: base, BaseRef: baseRef, PolicyHash: engine.HashPolicy(p)}
	return k, engine.DecisionID(k)
}

func s187Snapshot(pr int64, head, base, baseRef string) facts.PRSnapshot {
	return facts.PRSnapshot{
		Repo:               "app",
		PR:                 pr,
		Head:               head,
		Base:               base,
		BaseRef:            baseRef,
		Entries:            []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
		Links:              []facts.SnapshotLink{},
		Complete:           true,
		Initiators:         []int64{101},
		InitiatorsComplete: true,
	}
}

func TestS1877_SignerRefusesBadBaseRefAndNeverPostsPlainName(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))

	// Missing base_ref is refused before loading or posting anything.
	req := settleReq(k, id, 1)
	req.BaseRef = ""
	if _, apiErr := env.service.Settle(context.Background(), req); apiErr == nil || apiErr.Status != 400 || apiErr.Code != "invalid_request" {
		t.Fatalf("missing base_ref = %v, want 400 invalid_request", apiErr)
	}
	// Over-long base_ref cannot encode a check name and posts nothing.
	over := settleReq(k, id, 1)
	over.BaseRef = strings.Repeat("a", 120)
	overK := k
	overK.BaseRef = over.BaseRef
	over.DecisionID = engine.DecisionID(overK)
	if _, apiErr := env.service.Settle(context.Background(), over); apiErr == nil || apiErr.Status != 400 || apiErr.Code != "invalid_request" {
		t.Fatalf("over-long base_ref = %v, want 400 invalid_request", apiErr)
	}
	// A base_ref that disagrees with the latest snapshot is stale (409).
	kDev, idDev := s187Key(p, 1, env.head, env.base, "dev")
	mismatch := settleReq(kDev, idDev, 1)
	if _, apiErr := env.service.Settle(context.Background(), mismatch); apiErr == nil || apiErr.Status != 409 || apiErr.Code != "stale" {
		t.Fatalf("mismatched base_ref = %v, want 409 stale", apiErr)
	}
	if runs := env.runs(env.head, true); len(runs) != 0 {
		t.Fatalf("bad base_ref posted %d check runs", len(runs))
	}

	resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	if apiErr != nil || resp.Conclusion != "success" {
		t.Fatalf("valid settle = %+v, %v; want success", resp, apiErr)
	}
	runs := env.runs(env.head, true)
	if len(runs) != 1 {
		t.Fatalf("check runs = %d, want 1", len(runs))
	}
	run := runs[0]
	if run.GetName() != checkname.ContextFor("main") {
		t.Errorf("check run name = %q, want %q", run.GetName(), checkname.ContextFor("main"))
	}
	if strings.Contains(run.GetName(), "merge-checkers") && run.GetName() == "merge-checkers" {
		t.Errorf("plain check name posted")
	}
	if !strings.Contains(run.GetOutput().GetTitle(), "(base "+shortBaseSHA(env.base)+")") {
		t.Errorf("check title %q missing short base hash %s", run.GetOutput().GetTitle(), shortBaseSHA(env.base))
	}
	summary := run.GetOutput().GetSummary()
	if !strings.Contains(summary, "base_ref: `main`") || !strings.Contains(summary, "base_sha: "+env.base) {
		t.Errorf("check summary missing base info: %q", summary)
	}
}

func TestS1875_ReleaseForOneBaseNeverPassesAnother(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	kMain, idMain := s187Key(p, 1, env.head, env.base, "main")
	kDev, idDev := s187Key(p, 2, env.head, env.base, "dev")
	env.seedDecision(kMain, idMain, 1)
	env.seedDecision(kDev, idDev, 2)
	env.seedSnapshot(s187Snapshot(1, env.head, env.base, "main"))
	env.seedSnapshot(s187Snapshot(2, env.head, env.base, "dev"))
	env.seedVerdicts(idMain, makeVerdict(idMain, "review", engine.VerdictDeny, 100))
	env.seedVerdicts(idDev, makeVerdict(idDev, "review", engine.VerdictDeny, 100))

	relDev := s187Release(t, kDev, idDev, 2)
	env.service.verifier = stubReleaseVerifier{releases: []engine.Release{relDev}}

	// Main is held; the dev release must not pass main.
	if resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(kMain, idMain, 1)); apiErr != nil || resp.Conclusion != "failure" {
		t.Fatalf("settle main with dev release = %+v, %v; want failure", resp, apiErr)
	}
	// Dev's own release passes dev.
	if resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(kDev, idDev, 2)); apiErr != nil || resp.Conclusion != "success" {
		t.Fatalf("settle dev with dev release = %+v, %v; want success", resp, apiErr)
	}
	runs := env.runs(env.head, true)
	if len(runs) != 2 {
		t.Fatalf("check runs = %d, want 2", len(runs))
	}
	byName := map[string]string{}
	for _, r := range runs {
		byName[r.GetName()] = r.GetConclusion()
	}
	if byName[checkname.ContextFor("main")] != "failure" || byName[checkname.ContextFor("dev")] != "success" {
		t.Errorf("check conclusions = %v, want main failure and dev success", byName)
	}
	if _, plain := byName["merge-checkers"]; plain {
		t.Errorf("plain check posted: %v", byName)
	}
	// Re-settling main after dev's success must not post success or a new run.
	again, apiErr := env.httpClient.Settle(context.Background(), settleReq(kMain, idMain, 1))
	if apiErr != nil || again.Conclusion != "failure" {
		t.Fatalf("re-settle main = %+v, %v; want failure", again, apiErr)
	}
	if got := len(env.runs(env.head, true)); got != 2 {
		t.Errorf("check runs after main retry = %d, want 2", got)
	}

	// Conversely a main release never passes dev.
	env2 := newTestEnv(t, nil)
	env2.seedPolicy(p)
	k2Main, id2Main := s187Key(p, 1, env2.head, env2.base, "main")
	k2Dev, id2Dev := s187Key(p, 2, env2.head, env2.base, "dev")
	env2.seedDecision(k2Main, id2Main, 1)
	env2.seedDecision(k2Dev, id2Dev, 2)
	env2.seedSnapshot(s187Snapshot(1, env2.head, env2.base, "main"))
	env2.seedSnapshot(s187Snapshot(2, env2.head, env2.base, "dev"))
	env2.seedVerdicts(id2Main, makeVerdict(id2Main, "review", engine.VerdictDeny, 100))
	env2.seedVerdicts(id2Dev, makeVerdict(id2Dev, "review", engine.VerdictDeny, 100))
	relMain := s187Release(t, k2Main, id2Main, 1)
	env2.service.verifier = stubReleaseVerifier{releases: []engine.Release{relMain}}
	if resp, apiErr := env2.httpClient.Settle(context.Background(), settleReq(k2Dev, id2Dev, 2)); apiErr != nil || resp.Conclusion != "failure" {
		t.Fatalf("settle dev with main release = %+v, %v; want failure", resp, apiErr)
	}
	if resp, apiErr := env2.httpClient.Settle(context.Background(), settleReq(k2Main, id2Main, 1)); apiErr != nil || resp.Conclusion != "success" {
		t.Fatalf("settle main with main release = %+v, %v; want success", resp, apiErr)
	}
}

func s187Release(t *testing.T, k engine.Key, id string, pr int64) engine.Release {
	t.Helper()
	action := engine.ReleaseAction{
		Action: "release", Org: k.Org, Repo: k.Repo, PR: pr,
		Head: k.Head, Base: k.Base, BaseRef: k.BaseRef,
		Decision: id, PolicyHash: k.PolicyHash,
		Nonce: "nonce-1", Expires: 300,
	}
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("action.Digest: %v", err)
	}
	return engine.Release{Action: action, Signatures: []engine.Signature{{
		Person: "alice", GitHubID: 999, Credential: "cred-alice", Digest: digest,
		UserVerified: true, AAGUID: "aaguid-test", UsableAfter: 0, SignedAt: 200,
	}}}
}

func TestS18712_ExistingAppWithoutOrgRulesetsPermissionRefusesDoctorTokenOnly(t *testing.T) {
	legacyPerms := map[string]string{
		"checks":                      "write",
		"pull_requests":               "write",
		"contents":                    "read",
		"members":                     "read",
		"administration":              "read",
		"organization_administration": "read",
		"merge_queues":                "read",
	}
	env := newTestEnvWithAppPermissions(t, nil, legacyPerms)
	ctx := context.Background()

	// The doctor token now requests organization_rulesets: GitHub refuses the
	// whole token for an existing App installed without the permission.
	_, apiErr := env.service.MintReadToken(ctx, MintRequest{Repo: "acme/app", Purpose: "doctor"})
	if apiErr == nil || apiErr.Status != 502 || apiErr.Code != "github_error" {
		t.Fatalf("doctor token with old App = %+v, want 502 github_error (GitHub refused the permission set)", apiErr)
	}

	// Ingest uses a different permission set and keeps working, so the gate
	// keeps checking and settling PRs.
	ingest, apiErr := env.service.MintReadToken(ctx, MintRequest{Repo: "acme/app", Purpose: "ingest"})
	if apiErr != nil {
		t.Fatalf("ingest token with old App = %+v, want success", apiErr)
	}
	if ingest.Token == "" || ingest.Permissions["contents"] != "read" || ingest.Permissions["pull_requests"] != "read" {
		t.Errorf("ingest token = %+v, want scoped read token", ingest.Permissions)
	}
	if _, ok := ingest.Permissions["organization_rulesets"]; ok {
		t.Errorf("ingest token unexpectedly has organization_rulesets: %v", ingest.Permissions)
	}
}

func TestS18710_CheckSummaryEscapesBaseRefMarkdown(t *testing.T) {
	refs := []string{
		"main",
		"feat/`x`<@y&z",
		"`leading",
		"trailing`",
	}
	for _, ref := range refs {
		got := checkSummary("abc123", ref, "deadbeef", nil)
		line, _, _ := strings.Cut(got, "\n")
		if !strings.HasPrefix(line, "base_ref: `") {
			t.Errorf("base_ref summary line for %q = %q, want code span", ref, line)
		}
		// The raw branch must not appear outside a code-span fence.
		if ref != "main" && !strings.Contains(line, "``"+ref+"``") && !strings.Contains(line, "`` "+ref+" ``") {
			t.Errorf("base_ref summary line for %q = %q, want backtick-fenced code span", ref, line)
		}
		if strings.Contains(line, "\n") {
			t.Errorf("base_ref summary injected a newline: %q", line)
		}
	}
}
