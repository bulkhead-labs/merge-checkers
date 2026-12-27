package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/enforce"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

const (
	enforceHintMaxBytes = 64 << 10
	// enforceHintMaxAppID bounds the non-secret hint app_id to the largest
	// integer exactly representable in JSON numbers; larger values are rejected
	// instead of being silently carried into integration_id.
	enforceHintMaxAppID = 1<<53 - 1
)

// enforceAppHint is the non-secret init hint mc init github writes (future
// M5-C) and a person may pass to mc enforce with --hint.
type enforceAppHint struct {
	AppID        int64    `json:"app_id"`
	Slug         string   `json:"slug"`
	Plan         string   `json:"plan"`
	RulesetScope string   `json:"ruleset_scope"`
	Repos        []string `json:"repos"`
}

func runEnforce(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc enforce", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var org, scopeFlag, hintFlag doctorOptionalString
	var branches doctorBranchList
	fs.Var(&org, "org", "organization login")
	fs.Var(&scopeFlag, "ruleset-scope", "org or repo (override)")
	fs.Var(&hintFlag, "hint", "non-secret init hint JSON file")
	fs.Var(&branches, "branch", "protected branch (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeEnforceUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "mc enforce: %v\n", err)
		writeEnforceUsage(stderr)
		return 2
	}
	if fs.NArg() != 1 {
		if fs.NArg() == 0 {
			fmt.Fprintln(stderr, "mc enforce: target OWNER/REPO or all is required")
		} else {
			fmt.Fprintf(stderr, "mc enforce: unexpected argument %q\n", fs.Arg(1))
		}
		writeEnforceUsage(stderr)
		return 2
	}
	if !org.set || !enforce.ValidOrg(org.val) {
		if !org.set {
			fmt.Fprintln(stderr, "mc enforce: --org is required")
		} else {
			fmt.Fprintln(stderr, "mc enforce: invalid --org value")
		}
		writeEnforceUsage(stderr)
		return 2
	}
	overrideScope := enforce.Scope("")
	if scopeFlag.set {
		if !enforce.ValidScope(scopeFlag.val) {
			fmt.Fprintln(stderr, "mc enforce: --ruleset-scope must be org or repo")
			writeEnforceUsage(stderr)
			return 2
		}
		overrideScope = enforce.Scope(scopeFlag.val)
	}
	for _, b := range branches.values {
		if !enforce.ValidBranch(b) {
			fmt.Fprintln(stderr, "mc enforce: invalid --branch value")
			writeEnforceUsage(stderr)
			return 2
		}
	}
	target := fs.Arg(0)
	if target != "all" {
		if !enforce.ValidRepo(target) {
			fmt.Fprintln(stderr, "mc enforce: target must be OWNER/REPO or all")
			writeEnforceUsage(stderr)
			return 2
		}
		owner, _, _ := strings.Cut(target, "/")
		if !strings.EqualFold(owner, org.val) {
			fmt.Fprintln(stderr, "mc enforce: target repository must belong to --org")
			writeEnforceUsage(stderr)
			return 2
		}
	}

	hint := enforceAppHint{}
	if hintFlag.set {
		var err error
		hint, err = readEnforceHint(hintFlag.val)
		if err != nil {
			fmt.Fprintf(stderr, "mc enforce: invalid --hint: %v\n", err)
			return 1
		}
		if hint.Plan != "" && !enforce.ValidPlan(strings.ToLower(hint.Plan)) {
			fmt.Fprintln(stderr, "mc enforce: invalid --hint plan")
			return 1
		}
		if hint.RulesetScope != "" && !enforce.ValidScope(hint.RulesetScope) {
			fmt.Fprintln(stderr, "mc enforce: invalid --hint ruleset_scope")
			return 1
		}
		if len(hint.Repos) > 1000 {
			fmt.Fprintln(stderr, "mc enforce: invalid --hint repos (too many)")
			return 1
		}
		for _, r := range hint.Repos {
			if !enforce.ValidRepo(r) {
				fmt.Fprintln(stderr, "mc enforce: invalid --hint repo")
				return 1
			}
			owner, _, _ := strings.Cut(r, "/")
			if !strings.EqualFold(owner, org.val) {
				fmt.Fprintln(stderr, "mc enforce: --hint repo must belong to --org")
				return 1
			}
		}
	}

	var repoList []string
	if target == "all" {
		seen := map[string]bool{}
		for _, r := range hint.Repos {
			key := strings.ToLower(r)
			if seen[key] {
				continue
			}
			seen[key] = true
			repoList = append(repoList, r)
		}
		if len(repoList) == 0 {
			fmt.Fprintln(stderr, "mc enforce: all requires a non-secret init hint (--hint FILE) with repos; the repository-scoped doctor read token cannot list organization repositories")
			return 1
		}
	} else {
		repoList = []string{target}
	}
	sort.Strings(repoList)

	apiURL := os.Getenv(settings.EnvGitHubAPIURL)
	if apiURL == "" {
		fmt.Fprintln(stderr, "mc enforce: "+settings.EnvGitHubAPIURL+" is required")
		return 1
	}
	signerURL := os.Getenv(settings.EnvSignerURL)
	if signerURL == "" {
		fmt.Fprintln(stderr, "mc enforce: "+settings.EnvSignerURL+" is required")
		return 1
	}
	var appID int64
	if raw := os.Getenv(settings.EnvGitHubAppID); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			fmt.Fprintln(stderr, "mc enforce: "+settings.EnvGitHubAppID+" must be a positive integer")
			return 1
		}
		appID = v
	} else if hint.AppID > 0 {
		appID = hint.AppID
	}
	if appID <= 0 {
		fmt.Fprintln(stderr, "mc enforce: "+settings.EnvGitHubAppID+" is required")
		return 1
	}
	client, err := gh.New(apiURL, nil)
	if err != nil {
		fmt.Fprintln(stderr, "mc enforce: invalid "+settings.EnvGitHubAPIURL)
		return 1
	}
	signerClient, err := signer.NewClient(signerURL, nil)
	if err != nil {
		fmt.Fprintln(stderr, "mc enforce: invalid "+settings.EnvSignerURL)
		return 1
	}
	tokens := signerDoctorTokens{client: signerClient}

	reads := make([]enforce.RepoFacts, 0, len(repoList))

	// Plan/scope state discovered from read-only calls.
	var observedPlan string
	planObserved := false
	orgRulesets := []gh.Ruleset{}
	orgRulesetsKnown := false
	orgRulesetsErr := ""
	orgRulesetsAttempted := false
	scopeResolved := false
	finalScope := enforce.ScopeRepo
	scopeNote := ""
	effectivePlan := func() string {
		if enforce.ValidPlan(observedPlan) {
			return observedPlan
		}
		return strings.ToLower(strings.TrimSpace(hint.Plan))
	}
	resolveScope := func() {
		if scopeResolved {
			return
		}
		scopeResolved = true
		planText := effectivePlan()
		if overrideScope != "" {
			finalScope = overrideScope
			scopeNote = "--ruleset-scope " + string(overrideScope) + " override"
			return
		}
		if hint.RulesetScope != "" {
			finalScope = enforce.Scope(hint.RulesetScope)
			scopeNote = "init hint"
			return
		}
		switch {
		case enforce.ValidPlan(planText) && planText != enforce.PlanFree:
			finalScope = enforce.ScopeOrg
			scopeNote = "org plan " + planText
		case enforce.ValidPlan(planText) && planText == enforce.PlanFree:
			finalScope = enforce.ScopeRepo
			scopeNote = "org plan free (no org rulesets)"
		default:
			finalScope = enforce.ScopeRepo
			scopeNote = "plan unknown; falling back to per-repo rulesets"
		}
	}

	for _, repo := range repoList {
		owner, name, _ := strings.Cut(repo, "/")
		facts := enforce.RepoFacts{Owner: owner, Name: name}
		tok, mintErr := tokens.MintDoctorToken(ctx, owner+"/"+name)
		if mintErr != nil {
			kind := doctor.TokenUnavailable
			var te *doctor.TokenError
			if errors.As(mintErr, &te) {
				kind = te.Kind
			}
			facts.TokenErr = string(kind)
			reads = append(reads, facts)
			continue
		}
		tokenValue := tok.Value
		tok.Value = ""
		ic, icErr := client.InstallationClient(tokenValue)
		tokenValue = ""
		if icErr != nil || ic == nil {
			facts.TokenErr = string(doctor.TokenUnavailable)
			reads = append(reads, facts)
			continue
		}
		func() {
			defer ic.Clear()
			if !planObserved {
				planObserved = true
				if info, err := ic.GetOrg(ctx, org.val); err == nil && info.Plan != nil {
					p := strings.ToLower(strings.TrimSpace(info.Plan.Name))
					if enforce.ValidPlan(p) {
						observedPlan = p
					}
				}
			}
			resolveScope()
			if finalScope == enforce.ScopeOrg && !orgRulesetsAttempted {
				orgRulesetsAttempted = true
				if list, _, err := ic.ListOrgRulesets(ctx, org.val); err == nil {
					orgRulesets = loadOrgRulesetDetails(ctx, ic, org.val, list)
					orgRulesetsKnown = true
				} else {
					orgRulesetsErr = enforceReadGapReason(err)
				}
			}
			if info, err := ic.GetRepo(ctx, owner, name); err == nil {
				facts.RepoKnown = true
				facts.DefaultBranch = info.DefaultBranch
				facts.Private = info.Private
			} else {
				facts.RepoErr = enforceReadGapReason(err)
			}
			if facts.RepoKnown {
				planText := effectivePlan()
				freePrivate := enforce.ValidPlan(planText) && planText == enforce.PlanFree && facts.Private
				if !freePrivate {
					if list, _, err := ic.ListRepoRulesets(ctx, owner, name, true); err == nil {
						facts.Rulesets = loadRepoRulesetDetails(ctx, ic, owner, name, list)
						facts.RulesetsKnown = true
					} else {
						facts.RulesetsErr = enforceReadGapReason(err)
					}
				}
			}
		}()
		reads = append(reads, facts)
	}
	resolveScope()

	planText := observedPlan
	planKnown := planObserved && enforce.ValidPlan(observedPlan)
	if !planKnown {
		hintPlan := strings.ToLower(strings.TrimSpace(hint.Plan))
		if enforce.ValidPlan(hintPlan) {
			planText = hintPlan
			planKnown = true
		} else {
			planText = ""
		}
	}
	// If no repo yielded a token, the scope note still describes the fallback.
	if !planObserved && scopeNote == "" {
		scopeNote = "plan unknown; falling back to per-repo rulesets"
	}

	plan, err := enforce.Build(enforce.Request{
		Org:              org.val,
		Scope:            finalScope,
		AppID:            appID,
		Plan:             planText,
		PlanKnown:        planKnown,
		ScopeNote:        scopeNote,
		ExplicitBranches: branches.values,
		OrgRulesets:      orgRulesets,
		OrgRulesetsKnown: orgRulesetsKnown,
		OrgRulesetsErr:   orgRulesetsErr,
		Repos:            reads,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mc enforce: %v\n", err)
		return 1
	}
	if err := enforce.Render(stdout, plan); err != nil {
		fmt.Fprintln(stderr, "mc enforce: output failed")
		return 1
	}
	if plan.HasOpen() {
		return 1
	}
	return 0
}

func readEnforceHint(path string) (enforceAppHint, error) {
	f, err := os.Open(path)
	if err != nil {
		return enforceAppHint{}, errors.New("file is unreadable")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, enforceHintMaxBytes+1))
	if err != nil {
		return enforceAppHint{}, errors.New("file is unreadable")
	}
	if len(data) > enforceHintMaxBytes {
		return enforceAppHint{}, errors.New("file is too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var hint enforceAppHint
	if err := dec.Decode(&hint); err != nil {
		return enforceAppHint{}, errors.New("file is not valid hint JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return enforceAppHint{}, errors.New("file is not valid hint JSON")
	}
	if hint.AppID < 0 {
		return enforceAppHint{}, errors.New("app_id must not be negative")
	}
	if hint.AppID > enforceHintMaxAppID {
		return enforceAppHint{}, errors.New("app_id is too large")
	}
	return hint, nil
}

// isBranchTargetRuleset reports whether a list summary targets branches.
// GitHub returns other targets (repository, push, tag, ...) with empty
// conditions; they do not apply to branches and are skipped before any detail
// read.
func isBranchTargetRuleset(rs gh.Ruleset) bool {
	return rs.Target == "" || rs.Target == "branch"
}

// loadOrgRulesetDetails fetches GET /orgs/{org}/rulesets/{id} for each
// branch-target summary from the list endpoint. A failed detail read keeps the
// summary with a ReadGap reason so the planner fails closed instead of treating
// the missing conditions/rules as empty.
func loadOrgRulesetDetails(ctx context.Context, ic *gh.InstallationClient, org string, list []gh.Ruleset) []gh.Ruleset {
	out := make([]gh.Ruleset, 0, len(list))
	for _, rs := range list {
		if !isBranchTargetRuleset(rs) {
			continue
		}
		if rs.ID <= 0 {
			rs.ReadGap = "ruleset summary has no id"
			out = append(out, rs)
			continue
		}
		detail, _, err := ic.GetOrgRuleset(ctx, org, rs.ID)
		if err != nil {
			rs.ReadGap = "detail read failed (" + enforceReadGapReason(err) + ")"
			out = append(out, rs)
			continue
		}
		out = append(out, detail)
	}
	return out
}

// loadRepoRulesetDetails fetches the detail endpoint for each applicable
// branch-target repo ruleset summary. Organization- and enterprise-sourced
// entries are read through the repository route with includes_parents=true,
// like doctor: it accepts metadata/administration read (the org route requires
// organization_rulesets read and can return unmodelled repository targeting
// fields), and GitHub omits repository_name from the repo-route response.
func loadRepoRulesetDetails(ctx context.Context, ic *gh.InstallationClient, owner, name string, list []gh.Ruleset) []gh.Ruleset {
	out := make([]gh.Ruleset, 0, len(list))
	for _, rs := range list {
		if !isBranchTargetRuleset(rs) {
			continue
		}
		if rs.ID <= 0 {
			rs.ReadGap = "ruleset summary has no id"
			out = append(out, rs)
			continue
		}
		includesParents := rs.SourceType == "Organization" || rs.SourceType == "Enterprise"
		detail, _, err := ic.GetRepoRuleset(ctx, owner, name, rs.ID, includesParents)
		if err != nil {
			rs.ReadGap = "detail read failed (" + enforceReadGapReason(err) + ")"
			out = append(out, rs)
			continue
		}
		out = append(out, detail)
	}
	return out
}

func enforceReadGapReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, gh.ErrResponseTooLarge) {
		return "response exceeded size limit"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	switch status := gh.StatusOf(err); status {
	case 403:
		return "read refused (HTTP 403)"
	case 401:
		return "authentication refused (HTTP 401)"
	case 404:
		return "not found (HTTP 404)"
	default:
		if status != 0 {
			return fmt.Sprintf("GitHub API returned HTTP %d", status)
		}
	}
	return "GitHub API request failed or timed out"
}

func writeEnforceUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc enforce --org ORG [--ruleset-scope org|repo] [--hint FILE] [--branch B]... <OWNER/REPO|all>")
	fmt.Fprintln(w, "  Prints exact person-run gh api commands for the merge-checkers ruleset.")
	fmt.Fprintln(w, "  Read-only: never writes GitHub and never uses an admin token.")
	fmt.Fprintln(w, "  Exit 0 only when every target is already enforced with no open findings.")
	fmt.Fprintln(w, "  Exit 1 when commands or open findings remain (including unreadable org bypass_actors reported as an open unknown finding),")
	fmt.Fprintln(w, "  or on input/runtime errors (invalid --hint file or content, all without --hint, missing config).")
	fmt.Fprintln(w, "  Exit 2 on flag/argument usage errors; --help exits 0.")
}
