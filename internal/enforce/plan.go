package enforce

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// Legacy ruleset and check names from pre-#187 docs. The plain check name is
// never generated; it is only recognised so the old ruleset is upgraded safely.
// Per-branch rulesets use their checkname.ContextFor(branch) name and context.
const (
	RulesetName  = "merge-checkers"
	CheckContext = "merge-checkers"
	TargetBranch = "branch"
	Enforcement  = "active"
)

// Ruleset scope values.
type Scope string

const (
	ScopeOrg  Scope = "org"
	ScopeRepo Scope = "repo"
)

// Org plan names (lower case).
const (
	PlanFree       = "free"
	PlanTeam       = "team"
	PlanEnterprise = "enterprise"
)

// Closed finding ids. MC-D-* match the doctor probe ids for the same condition;
// MC-E-* are enforce's own ruleset plan findings.
const (
	FindingBypassUnknown     = "MC-D-004"
	FindingAppToken          = "MC-D-010"
	FindingPrivateFree       = "MC-D-011"
	FindingReadGap           = "MC-D-012"
	FindingRulesetMissing    = "MC-E-001"
	FindingRulesetUpdating   = "MC-E-002"
	FindingLegacyUncovered   = "MC-E-003"
	FindingBranchUnencodable = "MC-E-004"
)

// Closed finding statuses and severities.
const (
	StatusFinding = "finding"
	StatusUnknown = "unknown"

	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// Target states.
const (
	StateUpToDate   = "up-to-date"
	StateCreate     = "create"
	StateUpdate     = "update"
	StatePersonOnly = "person-only"
	StateUnknown    = "unknown"
)

var (
	segmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	branchPattern  = regexp.MustCompile(`^[A-Za-z0-9/._-]{1,255}$`)
)

// ValidOrg reports whether org is a safe organization login segment.
func ValidOrg(org string) bool {
	return segmentPattern.MatchString(org) && org != "." && org != ".."
}

// ValidRepo reports whether repo is owner/name with safe path segments.
func ValidRepo(repo string) bool {
	if strings.Count(repo, "/") != 1 {
		return false
	}
	owner, name, _ := strings.Cut(repo, "/")
	return ValidOrg(owner) && ValidOrg(name)
}

// ValidBranch reports whether branch is a safe branch name.
func ValidBranch(branch string) bool {
	return branchPattern.MatchString(branch) && !strings.Contains(branch, "..") && branch != "." && branch != ".."
}

// ValidScope reports whether scope is org or repo.
func ValidScope(scope string) bool {
	return scope == string(ScopeOrg) || scope == string(ScopeRepo)
}

// ValidPlan reports whether plan is a recognized GitHub org plan name.
func ValidPlan(plan string) bool {
	switch plan {
	case PlanFree, PlanTeam, PlanEnterprise:
		return true
	}
	return false
}

// RepoFacts are the read-only facts for one target repository.
type RepoFacts struct {
	Owner         string
	Name          string
	DefaultBranch string
	Private       bool

	// TokenErr is a closed signer token error kind ("not_found", "refused"
	// or "unavailable"); empty when a doctor read token was minted.
	TokenErr string
	// RepoKnown/RepoErr describe the repository metadata read.
	RepoKnown bool
	RepoErr   string
	// RulesetsKnown/RulesetsErr describe ListRepoRulesets(includes_parents).
	RulesetsKnown bool
	RulesetsErr   string
	// Rulesets are the applicable repo rulesets (including org parents).
	Rulesets []gh.Ruleset
}

// Request is one pure planning request. The CLI fills it from read-only API
// calls; Plan itself never performs I/O.
type Request struct {
	Org       string
	Scope     Scope
	AppID     int64
	Plan      string
	PlanKnown bool
	ScopeNote string
	// ExplicitBranches are added to every target repository.
	ExplicitBranches []string
	// OrgRulesets is the best-effort GET /orgs/{org}/rulesets read.
	OrgRulesets      []gh.Ruleset
	OrgRulesetsKnown bool
	OrgRulesetsErr   string
	Repos            []RepoFacts
}

// Finding is one deterministic enforce or doctor-style finding.
type Finding struct {
	ID         string
	Scope      string
	Target     string
	Severity   string
	Status     string
	Evidence   string
	Expected   string
	Fix        string
	PersonOnly bool
}

// Command is one exact person-run `gh api` ruleset command.
type Command struct {
	Target string
	Method string
	Path   string
	Body   []byte
}

// String renders the exact command with a quoted heredoc JSON body.
func (c Command) String() string {
	return "gh api --method " + c.Method + " '" + c.Path + "' --input - <<'JSON'\n" + string(c.Body) + "\nJSON"
}

// TargetResult is the per-repository status line in the rendered plan.
type TargetResult struct {
	Repo     string
	Branches []string
	State    string
	Detail   string
}

// Plan is the deterministic result of planning one mc enforce run.
type Plan struct {
	Org       string
	Scope     Scope
	AppID     int64
	Plan      string
	PlanKnown bool
	ScopeNote string
	Rulesets  []string
	Targets   []TargetResult
	Commands  []Command
	Findings  []Finding
	Notes     []string
}

// HasOpen reports whether commands or open findings remain.
func (p Plan) HasOpen() bool {
	return len(p.Commands) > 0 || len(p.Findings) > 0
}

type ruleCheck struct {
	Context       string `json:"context"`
	IntegrationID *int64 `json:"integration_id,omitempty"`
}

type ruleParams struct {
	RequiredStatusChecks []ruleCheck `json:"required_status_checks"`
	Strict               bool        `json:"strict_required_status_checks_policy"`
	DoNotEnforceOnCreate *bool       `json:"do_not_enforce_on_create,omitempty"`
}

type rulesetRule struct {
	Type       string      `json:"type"`
	Parameters *ruleParams `json:"parameters,omitempty"`
}

type refNameCondition struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

type repoNameCondition struct {
	Include   []string `json:"include"`
	Exclude   []string `json:"exclude"`
	Protected *bool    `json:"protected,omitempty"`
}

type conditions struct {
	RefName        refNameCondition   `json:"ref_name"`
	RepositoryName *repoNameCondition `json:"repository_name,omitempty"`
}

// BypassActor is the empty bypass list the generated body always writes.
type BypassActor struct{}

type rulesetBody struct {
	Name         string            `json:"name"`
	Target       string            `json:"target"`
	Enforcement  string            `json:"enforcement"`
	BypassActors []BypassActor     `json:"bypass_actors"`
	Conditions   conditions        `json:"conditions"`
	Rules        []json.RawMessage `json:"rules"`
}

type repoAnalysis struct {
	facts      RepoFacts
	key        string
	blocked    bool
	personOnly bool
	unknown    bool
	branches   []string
	readGaps   []string
}

// Build builds the deterministic enforce plan from read-only facts.
//
// #187 D3: one check ruleset per protected branch name with exact refs and a
// per-base required check merge-checkers/<branch>. Existing legacy
// merge-checkers rulesets are updated after every per-branch ruleset command
// so the plain required check is removed while deletion and force-push
// protection stay in place, but only when every repository and branch the
// legacy ruleset covers has a per-branch ruleset; otherwise the plain check
// stays (blocked, never fail-open) and MC-E-003 reports what is uncovered.
func Build(req Request) (Plan, error) {
	if !ValidOrg(req.Org) {
		return Plan{}, errors.New("enforce: valid org is required")
	}
	if req.AppID <= 0 {
		return Plan{}, errors.New("enforce: positive App id is required")
	}
	if !ValidScope(string(req.Scope)) {
		return Plan{}, errors.New("enforce: ruleset scope must be org or repo")
	}
	for _, b := range req.ExplicitBranches {
		if !ValidBranch(b) || checkname.ContextFor(b) == "" {
			return Plan{}, errors.New("enforce: invalid or over-long branch name")
		}
	}
	if len(req.Repos) == 0 {
		return Plan{}, errors.New("enforce: at least one repository is required")
	}
	planName := strings.ToLower(strings.TrimSpace(req.Plan))
	planKnown := req.PlanKnown && ValidPlan(planName)
	if !planKnown {
		planName = ""
	}
	if req.Scope == ScopeOrg && planKnown && planName == PlanFree {
		return Plan{}, errors.New("enforce: org rulesets are not available on the Free plan")
	}

	repos := append([]RepoFacts(nil), req.Repos...)
	for i := range repos {
		if !ValidOrg(repos[i].Owner) || !ValidOrg(repos[i].Name) {
			return Plan{}, errors.New("enforce: invalid repository name")
		}
		if !strings.EqualFold(repos[i].Owner, req.Org) {
			return Plan{}, errors.New("enforce: repository must belong to the organization")
		}
		if repos[i].DefaultBranch != "" && !ValidBranch(repos[i].DefaultBranch) {
			return Plan{}, errors.New("enforce: invalid default branch name")
		}
	}
	sort.Slice(repos, func(i, j int) bool {
		return strings.ToLower(repos[i].Owner+"/"+repos[i].Name) < strings.ToLower(repos[j].Owner+"/"+repos[j].Name)
	})

	out := Plan{
		Org:       req.Org,
		Scope:     req.Scope,
		AppID:     req.AppID,
		Plan:      planName,
		PlanKnown: planKnown,
		ScopeNote: req.ScopeNote,
	}
	addFinding := func(f Finding) { out.Findings = append(out.Findings, f) }
	addNote := func(note string) { out.Notes = appendUnique(out.Notes, note) }

	analyses := make([]repoAnalysis, 0, len(repos))
	for _, rf := range repos {
		a := repoAnalysis{facts: rf, key: rf.Owner + "/" + rf.Name}
		if rf.TokenErr != "" {
			a.blocked = true
			a.unknown = true
			f := Finding{
				ID:       FindingAppToken,
				Scope:    string(ScopeRepo),
				Target:   a.key,
				Severity: SeverityHigh,
				Status:   StatusUnknown,
				Evidence: "the signer could not be reached to mint a doctor read token",
				Expected: "the App is installed on the repository, not suspended, and a read-only doctor token can be minted",
				Fix:      "check MC_SIGNER_URL and the signer role, then re-run mc enforce",
			}
			switch rf.TokenErr {
			case "not_found":
				f.Status = StatusFinding
				f.Evidence = "the App is not installed on " + a.key
				f.Fix = "install the GitHub App on the repository's organization, covering this repository, then re-run mc enforce"
			case "refused":
				f.Status = StatusFinding
				f.Evidence = "the signer refused a doctor read token (the installation is suspended, or the existing App installation has not approved the Organization permissions → Rulesets (organization_rulesets: read) grant; see docs/runbooks/github-app-permissions.md)"
				f.Fix = "approve Organization permissions → Rulesets (organization_rulesets: read) for the App installation (see docs/runbooks/github-app-permissions.md), check it is not suspended, then re-run mc enforce"
			}
			addFinding(f)
			out.Targets = append(out.Targets, TargetResult{Repo: a.key, State: StateUnknown, Detail: "doctor read token unavailable"})
			analyses = append(analyses, a)
			continue
		}
		if !rf.RepoKnown {
			a.blocked = true
			a.unknown = true
			addFinding(Finding{
				ID:       FindingReadGap,
				Scope:    string(ScopeRepo),
				Target:   a.key,
				Severity: SeverityLow,
				Status:   StatusUnknown,
				Evidence: "repository metadata unavailable (" + rf.RepoErr + ")",
				Expected: "repository metadata and organization plan are readable with the doctor read token",
				Fix:      "fix the read gap and re-run mc enforce",
			})
			out.Targets = append(out.Targets, TargetResult{Repo: a.key, State: StateUnknown, Detail: "repository metadata unavailable"})
			analyses = append(analyses, a)
			continue
		}
		if planKnown && planName == PlanFree && rf.Private {
			a.blocked = true
			a.personOnly = true
			addFinding(Finding{
				ID:         FindingPrivateFree,
				Scope:      string(ScopeRepo),
				Target:     a.key,
				Severity:   SeverityHigh,
				Status:     StatusFinding,
				Evidence:   "org plan free and repository is private: rulesets are unavailable, so this repository cannot be gated",
				Expected:   "the repository can be gated (public repository or Team/Enterprise plan)",
				Fix:        "org Settings → Billing and licensing → Upgrade to Team (making the repo public is the person's own choice and cannot be undone)",
				PersonOnly: true,
			})
			out.Targets = append(out.Targets, TargetResult{Repo: a.key, State: StatePersonOnly, Detail: "private repository on the Free plan cannot be gated (person-only: upgrade to Team)"})
			analyses = append(analyses, a)
			continue
		}
		if !rf.RulesetsKnown {
			a.blocked = true
			a.unknown = true
			addFinding(Finding{
				ID:       FindingReadGap,
				Scope:    string(ScopeRepo),
				Target:   a.key,
				Severity: SeverityLow,
				Status:   StatusUnknown,
				Evidence: "applicable rulesets unavailable (" + rf.RulesetsErr + ")",
				Expected: "repository rulesets and applicable organization rulesets are readable with the doctor read token",
				Fix:      "fix the read gap and re-run mc enforce",
			})
			out.Targets = append(out.Targets, TargetResult{Repo: a.key, State: StateUnknown, Detail: "applicable rulesets unavailable"})
			analyses = append(analyses, a)
			continue
		}
		for _, rs := range rf.Rulesets {
			if !isBranchRuleset(rs) {
				continue
			}
			if problem := rulesetReadProblem(rs); problem != "" {
				if req.Scope == ScopeOrg && isOrgSourced(rs) && req.OrgRulesetsKnown {
					continue
				}
				label := rulesetLabel(rs)
				a.readGaps = append(a.readGaps, label+" is not fully readable: "+problem)
				addFinding(Finding{
					ID:       FindingReadGap,
					Scope:    string(ScopeRepo),
					Target:   a.key,
					Severity: SeverityLow,
					Status:   StatusUnknown,
					Evidence: label + " is not fully readable (" + problem + "); its branches and rules cannot be verified",
					Expected: "every applicable ruleset detail is readable with modelled conditions and rules",
					Fix:      "fix the ruleset read gap and re-run mc enforce",
				})
			}
		}
		allBranches := repoBranches(rf, req.ExplicitBranches)
		var unencodable []string
		for _, b := range allBranches {
			if checkname.ContextFor(b) != "" {
				a.branches = append(a.branches, b)
				continue
			}
			unencodable = append(unencodable, b)
		}
		if len(unencodable) > 0 {
			addFinding(Finding{
				ID:       FindingBranchUnencodable,
				Scope:    string(ScopeRepo),
				Target:   a.key,
				Severity: SeverityHigh,
				Status:   StatusFinding,
				Evidence: fmt.Sprintf("protected branch name(s) cannot be encoded as a merge-checkers check name within %d bytes: %s", checkname.MaxLen, quoteList(unencodable)),
				Expected: fmt.Sprintf("every protected branch name encodes as merge-checkers/<branch> within %d bytes", checkname.MaxLen),
				Fix:      "shorten or rename the branch, or protect a branch whose name fits the check-name limit, then re-run mc enforce",
			})
		}
		analyses = append(analyses, a)
	}

	orgReadGapDetails := []string{}
	if req.Scope == ScopeOrg && req.OrgRulesetsKnown {
		for _, rs := range req.OrgRulesets {
			if !isBranchRuleset(rs) {
				continue
			}
			if problem := rulesetReadProblem(rs); problem != "" {
				label := rulesetLabel(rs)
				orgReadGapDetails = append(orgReadGapDetails, label+" is not fully readable: "+problem)
				addFinding(Finding{
					ID:       FindingReadGap,
					Scope:    string(ScopeOrg),
					Target:   req.Org,
					Severity: SeverityLow,
					Status:   StatusUnknown,
					Evidence: "organization " + label + " is not fully readable (" + problem + "); its repositories and rules cannot be verified",
					Expected: "every organization ruleset detail is readable with modelled conditions and rules",
					Fix:      "fix the organization ruleset read gap and re-run mc enforce",
				})
			}
		}
	}
	if req.Scope == ScopeOrg && !req.OrgRulesetsKnown && req.OrgRulesetsErr != "" {
		orgReadGapDetails = append(orgReadGapDetails, "organization ruleset list unreadable ("+req.OrgRulesetsErr+")")
		addFinding(Finding{
			ID:       FindingReadGap,
			Scope:    string(ScopeOrg),
			Target:   req.Org,
			Severity: SeverityLow,
			Status:   StatusUnknown,
			Evidence: "organization ruleset list unavailable (" + req.OrgRulesetsErr + "); organization rulesets cannot be verified from the list",
			Expected: "the organization ruleset list is readable with the doctor read token",
			Fix:      "fix the organization ruleset read permission or read gap and re-run mc enforce",
		})
	}

	// State/detail accumulation per repository for target lines.
	targets := map[string]*targetAgg{}
	orgTargets := &targetAgg{states: map[string]bool{}}
	addAction := func(repoKey, state, detail string) {
		if repoKey == "" {
			orgTargets.states[state] = true
			orgTargets.details = appendUnique(orgTargets.details, detail)
			return
		}
		t := targets[repoKey]
		if t == nil {
			t = &targetAgg{states: map[string]bool{}}
			targets[repoKey] = t
		}
		t.states[state] = true
		t.details = appendUnique(t.details, detail)
	}
	for _, a := range analyses {
		if len(a.readGaps) > 0 {
			addAction(a.key, StateUnknown, "ruleset read gap: "+strings.Join(a.readGaps, "; "))
		}
	}
	if len(orgReadGapDetails) > 0 {
		addAction("", StateUnknown, "organization ruleset read gap: "+strings.Join(orgReadGapDetails, "; "))
	}

	// Coverage records which (repo, branch) pairs will have a valid per-branch
	// ruleset once this plan is applied, so a legacy ruleset drops the plain
	// check only when every target it protects has a replacement.
	covered := map[string]map[string]bool{}
	markCovered := func(branch, repoName string) {
		repoName = strings.ToLower(repoName)
		if repoName == "" {
			return
		}
		if covered[branch] == nil {
			covered[branch] = map[string]bool{}
		}
		covered[branch][repoName] = true
	}
	repoDefaults := map[string]string{}
	for _, a := range analyses {
		if a.facts.DefaultBranch != "" {
			repoDefaults[strings.ToLower(a.facts.Name)] = a.facts.DefaultBranch
		}
	}

	// Per-branch ruleset commands first (safe upgrade order).
	var legacyCommands []func()
	ruleSet := map[string]bool{}
	addBranchRuleset := func(target, scopeName, repoKey string, existing *gh.Ruleset, branch string, orgScope bool, targetRepos []string) error {
		context := checkname.ContextFor(branch)
		ruleSet[context] = true
		if existing != nil {
			if problem := branchRulesetProblem(*existing, orgScope, branch); problem != "" {
				addNote("existing ruleset " + context + " cannot be safely updated (" + problem + "); no PUT printed")
				addFinding(Finding{
					ID:       FindingRulesetUpdating,
					Scope:    scopeName,
					Target:   target,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("existing ruleset %s cannot be safely updated (%s); refusing to print a PUT that could drop unrelated checks or coverage", context, problem),
					Expected: "existing per-branch ruleset details and conditions are fully readable and can be preserved in a rewrite",
					Fix:      "fix the ruleset read gap or review and update the ruleset in the GitHub UI, then re-run mc enforce",
				})
				addAction(repoKey, StateUnknown, "ruleset "+context+" cannot be safely updated ("+problem+"); no PUT printed")
				return nil
			}
		}
		body, err := buildBranchBody(existing, req.AppID, orgScope, targetRepos, branch)
		if err != nil {
			return err
		}
		if orgScope {
			for _, r := range targetRepos {
				if ValidOrg(r) {
					markCovered(branch, r)
				}
			}
		} else if _, name, ok := strings.Cut(repoKey, "/"); ok && ValidOrg(name) {
			markCovered(branch, name)
		}
		state := StateUpToDate
		detail := "up to date"
		var cmd *Command
		if existing == nil {
			state = StateCreate
			detail = "create ruleset " + context + " (POST)"
			path := "/repos/" + repoKey + "/rulesets"
			if orgScope {
				path = "/orgs/" + req.Org + "/rulesets"
			}
			cmd = &Command{Target: target, Method: "POST", Path: path, Body: body}
			addFinding(Finding{
				ID:       FindingRulesetMissing,
				Scope:    scopeName,
				Target:   target,
				Severity: SeverityHigh,
				Status:   StatusFinding,
				Evidence: fmt.Sprintf("ruleset %s is missing for branch %s; requires %s pinned to App integration id %d with exact ref refs/heads/%s and an empty bypass list", context, branch, context, req.AppID, branch),
				Expected: "an active per-branch ruleset requires " + context + " pinned to the App integration id with an empty bypass list, deletion and non_fast_forward rules and exact refs/heads/" + branch,
				Fix:      "apply the POST command below as a person with admin rights",
			})
		} else if existing.ID <= 0 {
			return errors.New("enforce: existing ruleset has no id")
		} else {
			matches, bypassUnknown, diffs := compareExisting(*existing, body, orgScope, req.AppID, context, context, true)
			if bypassUnknown {
				addNote("ruleset " + context + ": bypass_actors are not readable with the doctor read token; verify the bypass list is empty in GitHub (person-only)")
				addFinding(Finding{
					ID:         FindingBypassUnknown,
					Scope:      scopeName,
					Target:     target,
					Severity:   SeverityHigh,
					Status:     StatusUnknown,
					Evidence:   "organization ruleset " + context + " bypass_actors are not readable with the doctor read token; the empty bypass list cannot be verified",
					Expected:   "the " + context + " org ruleset bypass list is empty (no bypass actors and admins are enforced)",
					Fix:        "verify the bypass list is empty in the GitHub UI (person-only) and apply the PUT command if one is printed",
					PersonOnly: true,
				})
			}
			if !matches {
				state = StateUpdate
				detail = "update ruleset " + context + " (PUT)"
				path := fmt.Sprintf("/repos/%s/rulesets/%d", repoKey, existing.ID)
				if orgScope {
					path = fmt.Sprintf("/orgs/%s/rulesets/%d", req.Org, existing.ID)
				}
				cmd = &Command{Target: target, Method: "PUT", Path: path, Body: body}
				addFinding(Finding{
					ID:       FindingRulesetUpdating,
					Scope:    scopeName,
					Target:   target,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("ruleset %s needs update for branch %s: %s", context, branch, strings.Join(diffs, "; ")),
					Expected: "an active per-branch ruleset requires " + context + " pinned to the App integration id with an empty bypass list, deletion and non_fast_forward rules and exact refs/heads/" + branch,
					Fix:      "apply the PUT command below as a person with admin rights",
				})
			} else if bypassUnknown {
				state = StateUnknown
				detail = "bypass_actors not readable with the doctor read token"
			}
		}
		if cmd != nil {
			out.Commands = append(out.Commands, *cmd)
		}
		addAction(repoKey, state, detail)
		return nil
	}

	// Legacy ruleset update command builder (appended after per-branch).
	addLegacy := func(target, scopeName, repoKey, org string, existing gh.Ruleset, orgScope bool) error {
		name := RulesetName
		if existing.ID <= 0 {
			return nil
		}
		if problem := legacyConditionProblem(existing, orgScope); problem != "" {
			addFinding(Finding{
				ID:       FindingLegacyUncovered,
				Scope:    scopeName,
				Target:   target,
				Severity: SeverityHigh,
				Status:   StatusFinding,
				Evidence: fmt.Sprintf("legacy ruleset %s cannot be safely rewritten (%s); the plain %s check is kept and no PUT is printed", name, problem, CheckContext),
				Expected: fmt.Sprintf("legacy ruleset %s details, conditions and rules are fully readable before any rewrite", name),
				Fix:      "fix the ruleset read gap or review and update the legacy ruleset in the GitHub UI, then re-run mc enforce",
			})
			addNote("legacy ruleset " + name + " cannot be safely rewritten (" + problem + "); no PUT printed and the plain " + CheckContext + " check is kept")
			addAction(repoKey, StateUnknown, "legacy ruleset details unavailable or conditions not fully modelled; plain check kept (no PUT)")
			return nil
		}
		hadGate := legacyHasGateCheck(existing)
		dropGate := true
		var uncovered []string
		if hadGate {
			repoName := ""
			if !orgScope {
				_, repoName, _ = strings.Cut(repoKey, "/")
			}
			uncovered = legacyUncovered(existing, orgScope, repoName, covered, repoDefaults)
			dropGate = len(uncovered) == 0
		}
		body, err := buildLegacyBody(existing, orgScope, dropGate)
		if err != nil {
			return err
		}
		if !dropGate {
			addFinding(Finding{
				ID:       FindingLegacyUncovered,
				Scope:    scopeName,
				Target:   target,
				Severity: SeverityHigh,
				Status:   StatusFinding,
				Evidence: fmt.Sprintf("legacy ruleset %s keeps the plain %s check because its per-branch replacements do not cover every repository and branch it protects: %s", name, CheckContext, strings.Join(uncovered, ", ")),
				Expected: fmt.Sprintf("every repository and branch covered by the legacy %s ruleset has a per-branch ruleset requiring merge-checkers/<branch> before the plain check is dropped", name),
				Fix:      "add a per-branch ruleset for the listed repositories and branches (run mc enforce --org " + org + " with every repository the legacy ruleset covers and --branch for each branch it covers), apply those commands, then re-run mc enforce",
			})
			addNote("legacy ruleset " + name + " keeps the plain " + CheckContext + " check until every repository and branch it covers has a per-branch ruleset: " + strings.Join(uncovered, ", "))
		}
		matches, bypassUnknown, diffs := compareExisting(existing, body, orgScope, req.AppID, name, "", dropGate)
		if bypassUnknown {
			addNote("legacy ruleset " + name + ": bypass_actors are not readable with the doctor read token; verify the bypass list is empty in GitHub (person-only)")
			addFinding(Finding{
				ID:         FindingBypassUnknown,
				Scope:      scopeName,
				Target:     target,
				Severity:   SeverityHigh,
				Status:     StatusUnknown,
				Evidence:   "organization ruleset " + name + " bypass_actors are not readable with the doctor read token; the empty bypass list cannot be verified",
				Expected:   "the " + name + " org ruleset bypass list is empty (no bypass actors and admins are enforced)",
				Fix:        "verify the bypass list is empty in the GitHub UI (person-only) and apply the PUT command if one is printed",
				PersonOnly: true,
			})
		}
		if matches {
			if !dropGate {
				addAction(repoKey, StateUnknown, "legacy ruleset keeps the plain "+CheckContext+" check (uncovered repositories or branches)")
			}
			if bypassUnknown {
				addAction(repoKey, StateUnknown, "bypass_actors not readable with the doctor read token")
			}
			return nil
		}
		path := fmt.Sprintf("/repos/%s/rulesets/%d", repoKey, existing.ID)
		if orgScope {
			path = fmt.Sprintf("/orgs/%s/rulesets/%d", org, existing.ID)
		}
		cmd := Command{Target: target, Method: "PUT", Path: path, Body: body}
		legacyCommands = append(legacyCommands, func() {
			out.Commands = append(out.Commands, cmd)
			addNote("legacy ruleset " + name + " PUT commands are printed last: run them only after every per-branch ruleset POST/PUT command has succeeded; if a per-branch command fails, stop before applying any legacy PUT")
			if hadGate && dropGate {
				addFinding(Finding{
					ID:       FindingRulesetUpdating,
					Scope:    scopeName,
					Target:   target,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("legacy ruleset %s needs update (drops plain %s check while keeping deletion and non_fast_forward protection): %s", name, CheckContext, strings.Join(diffs, "; ")),
					Expected: "the legacy merge-checkers ruleset keeps deletion and non_fast_forward protection and no longer requires the plain merge-checkers check; per-branch rulesets require merge-checkers/<branch>",
					Fix:      "apply the PUT command below as a person with admin rights only after every per-branch ruleset command above has succeeded; stop if any per-branch command fails",
				})
			} else if !hadGate {
				addFinding(Finding{
					ID:       FindingRulesetUpdating,
					Scope:    scopeName,
					Target:   target,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("legacy ruleset %s needs update (keeps deletion and non_fast_forward protection and no longer requires the plain %s check): %s", name, CheckContext, strings.Join(diffs, "; ")),
					Expected: "the legacy merge-checkers ruleset keeps deletion and non_fast_forward protection and no longer requires the plain merge-checkers check; per-branch rulesets require merge-checkers/<branch>",
					Fix:      "apply the PUT command below as a person with admin rights",
				})
			} else {
				addFinding(Finding{
					ID:       FindingRulesetUpdating,
					Scope:    scopeName,
					Target:   target,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("legacy ruleset %s needs update (keeps plain %s check because per-branch replacements are incomplete; keeps deletion and non_fast_forward protection): %s", name, CheckContext, strings.Join(diffs, "; ")),
					Expected: "the legacy merge-checkers ruleset keeps deletion and non_fast_forward protection and keeps the plain merge-checkers check until every repository and branch it covers has a per-branch ruleset; per-branch rulesets require merge-checkers/<branch>",
					Fix:      "apply the PUT command below as a person with admin rights only after every per-branch ruleset command above has succeeded; stop if any per-branch command fails",
				})
			}
		})
		addAction(repoKey, StateUpdate, "upgrade legacy ruleset "+name+" (PUT)")
		return nil
	}

	if req.Scope == ScopeOrg {
		if !req.OrgRulesetsKnown && req.OrgRulesetsErr != "" {
			addNote("organization ruleset list is unreadable with the doctor read token (" + req.OrgRulesetsErr + "); existing org rulesets are only observed through repositories they already target")
		}
		// Branch -> repositories map.
		branchRepos := map[string]map[string]bool{}
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			for _, b := range a.branches {
				if branchRepos[b] == nil {
					branchRepos[b] = map[string]bool{}
				}
				branchRepos[b][a.facts.Name] = true
			}
		}
		branches := sortedKeys2(branchRepos)
		if len(branches) > 0 {
			orgRulesets := collectOrgRulesets(req, analyses)
			for _, branch := range branches {
				context := checkname.ContextFor(branch)
				existing := findNamedRuleset(orgRulesets, context)
				targetRepos := map[string]bool{}
				for r := range branchRepos[branch] {
					targetRepos[r] = true
				}
				if existing != nil && existing.Conditions.RepositoryName != nil {
					for _, r := range existing.Conditions.RepositoryName.Include {
						targetRepos[r] = true
					}
				}
				reposList := sortedKeys(targetRepos)
				if err := addBranchRuleset(req.Org, string(ScopeOrg), "", existing, branch, true, reposList); err != nil {
					return Plan{}, err
				}
			}
			// Legacy org rulesets last.
			var legacy []gh.Ruleset
			seen := map[int64]bool{}
			for _, rs := range orgRulesets {
				if rs.Name == RulesetName && isOrgSourced(rs) && !seen[rs.ID] {
					seen[rs.ID] = true
					legacy = append(legacy, rs)
				}
			}
			sort.Slice(legacy, func(i, j int) bool { return legacy[i].ID < legacy[j].ID })
			for _, rs := range legacy {
				if err := addLegacy(req.Org, string(ScopeOrg), "", req.Org, rs, true); err != nil {
					return Plan{}, err
				}
			}
		}
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			state, detail := aggregateTarget(orgTargets)
			out.Targets = append(out.Targets, TargetResult{Repo: a.key, Branches: a.branches, State: state, Detail: detail})
		}
	} else {
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			for _, branch := range a.branches {
				context := checkname.ContextFor(branch)
				existing := findRepoNamedRuleset(a.facts.Rulesets, context)
				if err := addBranchRuleset(a.key, string(ScopeRepo), a.key, existing, branch, false, nil); err != nil {
					return Plan{}, err
				}
			}
		}
		// Legacy repo rulesets last (after all per-branch commands).
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			var legacy []gh.Ruleset
			seen := map[int64]bool{}
			for _, rs := range a.facts.Rulesets {
				if !isBranchRuleset(rs) {
					continue
				}
				if rs.Name == RulesetName && !isOrgSourced(rs) && !seen[rs.ID] {
					seen[rs.ID] = true
					legacy = append(legacy, rs)
				}
			}
			sort.Slice(legacy, func(i, j int) bool { return legacy[i].ID < legacy[j].ID })
			for _, rs := range legacy {
				if err := addLegacy(a.key, string(ScopeRepo), a.key, req.Org, rs, false); err != nil {
					return Plan{}, err
				}
			}
		}
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			t := targets[a.key]
			state, detail := aggregateTarget(t)
			out.Targets = append(out.Targets, TargetResult{Repo: a.key, Branches: a.branches, State: state, Detail: detail})
		}
	}
	for _, fn := range legacyCommands {
		fn()
	}
	out.Rulesets = sortedKeys(ruleSet)
	out.Targets = sortedTargets(out.Targets)
	sortFindings(out.Findings)
	out.Notes = uniqueSorted(out.Notes)
	return out, nil
}

type targetAgg struct {
	states  map[string]bool
	details []string
}

func aggregateTarget(t *targetAgg) (string, string) {
	if t == nil {
		return StateUpToDate, "up to date"
	}
	state := StateUpToDate
	switch {
	case t.states[StateCreate]:
		state = StateCreate
	case t.states[StateUpdate]:
		state = StateUpdate
	case t.states[StateUnknown]:
		state = StateUnknown
	}
	details := make([]string, 0, len(t.details))
	for _, d := range t.details {
		if d == "" {
			continue
		}
		if d == "up to date" && (state != StateUpToDate || len(t.details) > 1) {
			continue
		}
		details = append(details, d)
	}
	detail := "up to date"
	if len(details) > 0 {
		detail = strings.Join(details, "; ")
	} else if state != StateUpToDate {
		detail = state
	}
	return state, detail
}

func sortedKeys2(m map[string]map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedTargets(in []TargetResult) []TargetResult {
	sort.SliceStable(in, func(i, j int) bool { return strings.ToLower(in[i].Repo) < strings.ToLower(in[j].Repo) })
	out := in[:0]
	seen := map[string]bool{}
	for _, t := range in {
		key := strings.ToLower(t.Repo)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return out
}

func sortFindings(in []Finding) {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Evidence < b.Evidence
	})
}

func appendUnique(in []string, s string) []string {
	for _, v := range in {
		if v == s {
			return in
		}
	}
	return append(in, s)
}

func uniqueSorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return uniqueStrings(out)
}

func uniqueStrings(in []string) []string {
	out := in[:0]
	seen := map[string]bool{}
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func repoBranches(rf RepoFacts, explicit []string) []string {
	set := map[string]bool{}
	if ValidBranch(rf.DefaultBranch) {
		set[rf.DefaultBranch] = true
	}
	for _, b := range explicit {
		if ValidBranch(b) {
			set[b] = true
		}
	}
	for _, b := range discoverBranchesFromRulesets(rf.Rulesets) {
		set[b] = true
	}
	return sortedKeys(set)
}

// discoverBranchesFromRulesets reads concrete refs/heads/<branch> entries from
// ruleset ref_name conditions. Patterns are not enumerated.
func discoverBranchesFromRulesets(rulesets []gh.Ruleset) []string {
	set := map[string]bool{}
	for _, rs := range rulesets {
		if !isBranchRuleset(rs) || rs.Conditions.RefName == nil {
			continue
		}
		for _, p := range rs.Conditions.RefName.Include {
			if strings.HasPrefix(p, "refs/heads/") && !strings.ContainsAny(p, "*?") {
				b := strings.TrimPrefix(p, "refs/heads/")
				if ValidBranch(b) {
					set[b] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

func refNames(branches []string) []string {
	out := make([]string, 0, len(branches))
	for _, b := range branches {
		out = append(out, "refs/heads/"+b)
	}
	return out
}

func isOrgSourced(rs gh.Ruleset) bool {
	return rs.SourceType == "Organization" || rs.SourceType == "Enterprise"
}

// isBranchRuleset reports whether a ruleset targets branches. GitHub returns
// other targets (repository, push, tag, ...) with empty conditions; they do
// not apply to branches and are skipped. An empty target (older fixtures) is
// treated as branch.
func isBranchRuleset(rs gh.Ruleset) bool {
	return rs.Target == "" || rs.Target == TargetBranch
}

func collectOrgRulesets(req Request, analyses []repoAnalysis) []gh.Ruleset {
	byID := map[int64]gh.Ruleset{}
	if req.OrgRulesetsKnown {
		for _, rs := range req.OrgRulesets {
			if !isBranchRuleset(rs) {
				continue
			}
			byID[rs.ID] = rs
		}
	}
	for _, a := range analyses {
		for _, rs := range a.facts.Rulesets {
			if !isBranchRuleset(rs) {
				continue
			}
			if isOrgSourced(rs) {
				if _, seen := byID[rs.ID]; !seen {
					byID[rs.ID] = rs
				}
			}
		}
	}
	out := make([]gh.Ruleset, 0, len(byID))
	for _, rs := range byID {
		out = append(out, rs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func findNamedRuleset(rulesets []gh.Ruleset, name string) *gh.Ruleset {
	var found *gh.Ruleset
	for i := range rulesets {
		rs := rulesets[i]
		if !isBranchRuleset(rs) || rs.Name != name {
			continue
		}
		if found == nil || rs.ID < found.ID {
			cp := rs
			found = &cp
		}
	}
	return found
}

func findRepoNamedRuleset(rulesets []gh.Ruleset, name string) *gh.Ruleset {
	var found *gh.Ruleset
	for i := range rulesets {
		rs := rulesets[i]
		if !isBranchRuleset(rs) || rs.Name != name || isOrgSourced(rs) {
			continue
		}
		if found == nil || rs.ID < found.ID {
			cp := rs
			found = &cp
		}
	}
	return found
}

// buildBranchBody builds the full POST/PUT body for one exact branch, keeping
// unrelated rules/other required checks from the existing ruleset.
func buildBranchBody(existing *gh.Ruleset, appID int64, orgScope bool, targetRepoNames []string, branch string) ([]byte, error) {
	context := checkname.ContextFor(branch)
	if context == "" {
		return nil, errors.New("enforce: branch cannot be encoded as a check name")
	}
	body := rulesetBody{
		Name:         context,
		Target:       TargetBranch,
		Enforcement:  Enforcement,
		BypassActors: []BypassActor{},
		Conditions: conditions{
			RefName: refNameCondition{Include: []string{"refs/heads/" + branch}, Exclude: []string{}},
		},
	}
	if orgScope {
		repoSet := map[string]bool{}
		for _, name := range targetRepoNames {
			if ValidOrg(name) {
				repoSet[name] = true
			}
		}
		if existing != nil && existing.Conditions.RepositoryName != nil {
			for _, p := range existing.Conditions.RepositoryName.Include {
				repoSet[p] = true
			}
		}
		body.Conditions.RepositoryName = &repoNameCondition{Include: sortedKeys(repoSet), Exclude: []string{}}
	}
	rules, err := mergeBranchRules(existing, appID, context)
	if err != nil {
		return nil, err
	}
	body.Rules = rules
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("enforce: encode ruleset body: %w", err)
	}
	return data, nil
}

func rulesetReadProblem(rs gh.Ruleset) string {
	if rs.ReadGap != "" {
		return rs.ReadGap
	}
	if !rs.FullyRead() {
		var parts []string
		if rs.ConditionsAbsent {
			parts = append(parts, "conditions missing (list summary only)")
		}
		if rs.RulesAbsent {
			parts = append(parts, "rules missing (list summary only)")
		}
		if len(rs.UnmodelledConditions) > 0 {
			parts = append(parts, "unmodelled condition(s): "+strings.Join(rs.UnmodelledConditions, ", "))
		}
		return strings.Join(parts, "; ")
	}
	return ""
}

func rulesetLabel(rs gh.Ruleset) string {
	if rs.Name != "" {
		return fmt.Sprintf("ruleset %d (%q)", rs.ID, rs.Name)
	}
	return fmt.Sprintf("ruleset %d", rs.ID)
}

// legacyConditionProblem reports why a legacy ruleset cannot be safely
// rewritten with only the fields modelled here. An absent/empty ref_name or
// repository_name include would otherwise be narrowed to this run's branches
// or repositories.
func legacyConditionProblem(existing gh.Ruleset, orgScope bool) string {
	if problem := rulesetReadProblem(existing); problem != "" {
		return problem
	}
	if existing.Conditions.RefName == nil {
		return "ref_name condition is missing"
	}
	if len(existing.Conditions.RefName.Include) == 0 {
		return "ref_name include is empty"
	}
	if orgScope {
		if existing.Conditions.RepositoryName == nil {
			return "repository_name condition is missing"
		}
		if len(existing.Conditions.RepositoryName.Include) == 0 {
			return "repository_name include is empty"
		}
	}
	return ""
}

// branchRulesetProblem reports why an existing per-branch ruleset cannot be
// safely rewritten. Extra branch patterns or unmodelled repository targeting
// would be silently narrowed by the exact-ref PUT body.
func branchRulesetProblem(existing gh.Ruleset, orgScope bool, branch string) string {
	if problem := rulesetReadProblem(existing); problem != "" {
		return problem
	}
	if existing.Conditions.RefName == nil {
		return "ref_name condition is missing"
	}
	if len(existing.Conditions.RefName.Include) == 0 {
		return "ref_name include is empty"
	}
	want := "refs/heads/" + branch
	for _, p := range existing.Conditions.RefName.Include {
		if p != want {
			return fmt.Sprintf("ref_name includes %q beyond exact ref %s; rewriting would narrow branch coverage", p, want)
		}
	}
	if orgScope {
		if existing.Conditions.RepositoryName == nil {
			return "repository_name condition is missing"
		}
		if len(existing.Conditions.RepositoryName.Include) == 0 {
			return "repository_name include is empty"
		}
		for _, p := range existing.Conditions.RepositoryName.Include {
			if !ValidOrg(p) {
				return fmt.Sprintf("repository_name includes %q which cannot be preserved; rewriting would narrow repository coverage", p)
			}
		}
	}
	return ""
}

func legacyHasGateCheck(existing gh.Ruleset) bool {
	for _, r := range existing.Rules {
		if r.RequiredChecks == nil {
			continue
		}
		for _, c := range r.RequiredChecks.Checks {
			if isGateContext(c.Context) {
				return true
			}
		}
	}
	return false
}

// legacyUncovered returns the repositories/branches (or wildcard patterns)
// covered by a legacy plain-check ruleset that do not have a per-branch
// ruleset in this plan. Only exact refs and ~DEFAULT_BRANCH with a known
// default branch can be proven covered; patterns are reported, never guessed.
func legacyUncovered(existing gh.Ruleset, orgScope bool, repoName string, covered map[string]map[string]bool, repoDefaults map[string]string) []string {
	var out []string
	checkRefs := func(display, lower string) {
		refs := existing.Conditions.RefName
		if refs == nil || len(refs.Include) == 0 {
			out = append(out, "all branches (missing ref_name include)")
			return
		}
		def, defKnown := repoDefaults[lower]
		for _, p := range refs.Include {
			switch {
			case p == "~DEFAULT_BRANCH":
				if !defKnown || def == "" {
					out = append(out, display+"@~DEFAULT_BRANCH")
					continue
				}
				if !covered[def][lower] {
					out = append(out, display+"@refs/heads/"+def)
				}
			case strings.HasPrefix(p, "refs/heads/") && !strings.ContainsAny(p, "*?"):
				branch := strings.TrimPrefix(p, "refs/heads/")
				if !ValidBranch(branch) {
					out = append(out, fmt.Sprintf("%q", p))
					continue
				}
				if !covered[branch][lower] {
					out = append(out, display+"@"+p)
				}
			default:
				out = append(out, fmt.Sprintf("%q", p))
			}
		}
	}
	if orgScope {
		rn := existing.Conditions.RepositoryName
		if rn == nil || len(rn.Include) == 0 {
			return []string{"all repositories (missing repository_name include)"}
		}
		for _, p := range rn.Include {
			if p == "~ALL" || strings.ContainsAny(p, "*?") || !ValidOrg(p) {
				out = append(out, "repositories "+fmt.Sprintf("%q", p))
				continue
			}
			checkRefs(p, strings.ToLower(p))
		}
	} else {
		checkRefs(repoName, strings.ToLower(repoName))
	}
	sort.Strings(out)
	return uniqueStrings(out)
}

func quoteList(in []string) string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, fmt.Sprintf("%q", s))
	}
	return strings.Join(out, ", ")
}

func buildLegacyBody(existing gh.Ruleset, orgScope bool, dropGate bool) ([]byte, error) {
	body := rulesetBody{
		Name:         RulesetName,
		Target:       TargetBranch,
		Enforcement:  Enforcement,
		BypassActors: []BypassActor{},
		Conditions: conditions{
			RefName: refNameCondition{Include: []string{}, Exclude: []string{}},
		},
	}
	if existing.Conditions.RefName != nil {
		include := append([]string(nil), existing.Conditions.RefName.Include...)
		body.Conditions.RefName.Include = sortedUniqueStrings(include)
	}
	if orgScope {
		repoSet := map[string]bool{}
		if existing.Conditions.RepositoryName != nil {
			for _, p := range existing.Conditions.RepositoryName.Include {
				repoSet[p] = true
			}
		}
		body.Conditions.RepositoryName = &repoNameCondition{Include: sortedKeys(repoSet), Exclude: []string{}}
	}
	rules, err := mergeLegacyRules(existing, dropGate)
	if err != nil {
		return nil, err
	}
	body.Rules = rules
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("enforce: encode legacy ruleset body: %w", err)
	}
	return data, nil
}

func sortedUniqueStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	out = out[:0]
	seen := map[string]bool{}
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func isGateContext(c string) bool {
	return c == CheckContext || strings.HasPrefix(c, CheckContext+"/")
}

func mergeBranchRules(existing *gh.Ruleset, appID int64, context string) ([]json.RawMessage, error) {
	strict := false
	checks := []ruleCheck{}
	other := []json.RawMessage{}
	if existing != nil {
		for _, r := range existing.Rules {
			switch r.Type {
			case "deletion", "non_fast_forward":
			case "required_status_checks":
				if r.RequiredChecks != nil {
					if r.RequiredChecks.Strict {
						strict = true
					}
					for _, c := range r.RequiredChecks.Checks {
						if isGateContext(c.Context) {
							continue
						}
						checks = append(checks, ruleCheck{Context: c.Context, IntegrationID: cloneInt64(c.IntegrationID)})
					}
				}
			default:
				raw, err := ruleRaw(r)
				if err != nil {
					return nil, err
				}
				other = append(other, raw)
			}
		}
	}
	id := appID
	merged := make([]ruleCheck, 0, len(checks)+1)
	for _, c := range checks {
		merged = append(merged, c)
	}
	merged = append(merged, ruleCheck{Context: context, IntegrationID: &id})
	doNotEnforce := false
	reqParams := &ruleParams{
		RequiredStatusChecks: merged,
		Strict:               strict,
		DoNotEnforceOnCreate: &doNotEnforce,
	}
	requiredRule, err := marshalRule(rulesetRule{Type: "required_status_checks", Parameters: reqParams})
	if err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, 0, 3+len(other))
	out = append(out, json.RawMessage(`{"type":"deletion"}`), json.RawMessage(`{"type":"non_fast_forward"}`), requiredRule)
	out = append(out, other...)
	return out, nil
}

func mergeLegacyRules(existing gh.Ruleset, dropGate bool) ([]json.RawMessage, error) {
	strict := false
	checks := []ruleCheck{}
	other := []json.RawMessage{}
	for _, r := range existing.Rules {
		switch r.Type {
		case "deletion", "non_fast_forward":
		case "required_status_checks":
			if r.RequiredChecks != nil {
				if r.RequiredChecks.Strict {
					strict = true
				}
				for _, c := range r.RequiredChecks.Checks {
					if dropGate && isGateContext(c.Context) {
						continue
					}
					checks = append(checks, ruleCheck{Context: c.Context, IntegrationID: cloneInt64(c.IntegrationID)})
				}
			}
		default:
			raw, err := ruleRaw(r)
			if err != nil {
				return nil, err
			}
			other = append(other, raw)
		}
	}
	out := make([]json.RawMessage, 0, 3+len(other))
	out = append(out, json.RawMessage(`{"type":"deletion"}`), json.RawMessage(`{"type":"non_fast_forward"}`))
	if len(checks) > 0 {
		doNotEnforce := false
		reqParams := &ruleParams{
			RequiredStatusChecks: checks,
			Strict:               strict,
			DoNotEnforceOnCreate: &doNotEnforce,
		}
		requiredRule, err := marshalRule(rulesetRule{Type: "required_status_checks", Parameters: reqParams})
		if err != nil {
			return nil, err
		}
		out = append(out, requiredRule)
	}
	out = append(out, other...)
	return out, nil
}

func marshalRule(r rulesetRule) (json.RawMessage, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("enforce: encode rule: %w", err)
	}
	return json.RawMessage(data), nil
}

func cloneInt64(v *int64) *int64 {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func ruleRaw(r gh.Rule) (json.RawMessage, error) {
	if len(r.Raw) > 0 {
		return canonicalJSON(r.Raw)
	}
	switch r.Type {
	case "deletion", "non_fast_forward":
		return json.RawMessage(`{"type":"` + r.Type + `"}`), nil
	case "required_status_checks":
		p := &ruleParams{RequiredStatusChecks: []ruleCheck{}, Strict: false}
		if r.RequiredChecks != nil {
			p.Strict = r.RequiredChecks.Strict
			p.DoNotEnforceOnCreate = cloneBool(r.RequiredChecks.DoNotEnforceOnCreate)
			for _, c := range r.RequiredChecks.Checks {
				p.RequiredStatusChecks = append(p.RequiredStatusChecks, ruleCheck{Context: c.Context, IntegrationID: cloneInt64(c.IntegrationID)})
			}
		}
		return marshalRule(rulesetRule{Type: "required_status_checks", Parameters: p})
	default:
		return marshalRule(rulesetRule{Type: r.Type})
	}
}

func cloneBool(v *bool) *bool {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func canonicalJSON(raw []byte) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("enforce: invalid existing rule JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("enforce: invalid existing rule JSON")
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("enforce: encode existing rule JSON")
	}
	return json.RawMessage(data), nil
}

// compareExisting compares an existing ruleset with the desired body.
func compareExisting(existing gh.Ruleset, desiredJSON []byte, orgScope bool, appID int64, wantName, wantContext string, dropPlain bool) (matches, bypassUnknown bool, diffs []string) {
	var desired rulesetBody
	if err := json.Unmarshal(desiredJSON, &desired); err != nil {
		return false, false, []string{"desired body is invalid"}
	}
	conflicts := []string{}
	if existing.Name != wantName {
		conflicts = append(conflicts, "name is not "+wantName)
	}
	if existing.Target != TargetBranch {
		conflicts = append(conflicts, "target is not branch")
	}
	if existing.Enforcement != Enforcement {
		conflicts = append(conflicts, "enforcement is not active")
	}
	bypassUnknown = orgScope && isOrgSourced(existing) && existing.BypassActors == nil
	if existing.BypassActors != nil {
		if len(*existing.BypassActors) > 0 {
			conflicts = append(conflicts, fmt.Sprintf("bypass_actors has %d actor(s)", len(*existing.BypassActors)))
		}
	} else if !bypassUnknown {
		conflicts = append(conflicts, "bypass_actors is not readable")
	}

	refMatch := false
	if existing.Conditions.RefName != nil {
		refMatch = sameStringSet(existing.Conditions.RefName.Include, desired.Conditions.RefName.Include) &&
			sameStringSet(existing.Conditions.RefName.Exclude, desired.Conditions.RefName.Exclude)
	}
	if !refMatch {
		msg := "protected branches differ"
		if existing.Conditions.RefName != nil && len(existing.Conditions.RefName.Exclude) > 0 {
			msg = "protected branches differ (existing ref_name exclude patterns can defeat protection and are removed)"
		}
		conflicts = append(conflicts, msg)
	}
	if orgScope {
		repoMatch := false
		if existing.Conditions.RepositoryName != nil && desired.Conditions.RepositoryName != nil {
			repoMatch = sameStringSet(existing.Conditions.RepositoryName.Include, desired.Conditions.RepositoryName.Include) &&
				sameStringSet(existing.Conditions.RepositoryName.Exclude, desired.Conditions.RepositoryName.Exclude) &&
				sameBoolPtr(existing.Conditions.RepositoryName.Protected, desired.Conditions.RepositoryName.Protected)
		}
		if !repoMatch {
			msg := "target repositories differ"
			if existing.Conditions.RepositoryName != nil &&
				(len(existing.Conditions.RepositoryName.Exclude) > 0 || boolValue(existing.Conditions.RepositoryName.Protected)) {
				msg = "target repositories differ (existing repository_name exclusions can drop target repositories and are removed)"
			}
			conflicts = append(conflicts, msg)
		}
	}

	existingRules := make([]string, 0, len(existing.Rules))
	for _, r := range existing.Rules {
		raw, err := ruleRaw(r)
		if err != nil {
			conflicts = append(conflicts, "existing rules are unreadable")
			existingRules = nil
			break
		}
		canon, err := canonicalJSON(raw)
		if err != nil {
			conflicts = append(conflicts, "existing rules are unreadable")
			existingRules = nil
			break
		}
		existingRules = append(existingRules, string(canon))
	}
	desiredRules := make([]string, 0, len(desired.Rules))
	for _, raw := range desired.Rules {
		canon, err := canonicalJSON(raw)
		if err != nil {
			return false, false, []string{"desired rules are invalid"}
		}
		desiredRules = append(desiredRules, string(canon))
	}
	if existingRules != nil && !sameStrings(existingRules, desiredRules) {
		details := ruleDriftDetails(existing, appID, wantContext, dropPlain)
		if len(details) > 0 {
			conflicts = append(conflicts, details...)
		}
		if len(conflicts) == 0 {
			conflicts = append(conflicts, "rules differ")
		}
	} else if existingRules != nil && len(conflicts) == 0 {
		return true, bypassUnknown, nil
	}
	if len(conflicts) == 0 {
		return false, bypassUnknown, []string{"rules differ"}
	}
	return false, bypassUnknown, conflicts
}

func ruleDriftDetails(existing gh.Ruleset, appID int64, wantContext string, dropPlain bool) []string {
	out := []string{}
	hasDeletion, hasNonFF := false, false
	pinned := false
	hasGate := false
	hasPlain := false
	wrongContext := []string{}
	hasDNE := false
	dne := false
	for _, r := range existing.Rules {
		switch r.Type {
		case "deletion":
			hasDeletion = true
		case "non_fast_forward":
			hasNonFF = true
		case "required_status_checks":
			if r.RequiredChecks != nil {
				if r.RequiredChecks.DoNotEnforceOnCreate != nil {
					hasDNE = true
					dne = *r.RequiredChecks.DoNotEnforceOnCreate
				}
				for _, c := range r.RequiredChecks.Checks {
					if c.Context == CheckContext {
						hasPlain = true
					}
					if wantContext != "" && c.Context == wantContext {
						hasGate = true
						if c.IntegrationID != nil && *c.IntegrationID == appID {
							pinned = true
						}
					}
					if wantContext != "" && isGateContext(c.Context) && c.Context != wantContext {
						wrongContext = append(wrongContext, c.Context)
					}
				}
			} else if v, present := ruleDoNotEnforceOnCreate(r); present {
				hasDNE = true
				dne = v
			}
		}
	}
	if hasPlain && dropPlain {
		out = append(out, "required check merge-checkers (plain) is still present and must be dropped")
	}
	if wantContext != "" {
		if len(wrongContext) > 0 {
			sort.Strings(wrongContext)
			out = append(out, "required check(s) for another branch are present: "+strings.Join(uniqueStrings(wrongContext), ", "))
		}
		if !hasGate {
			out = append(out, fmt.Sprintf("required check %s is missing", wantContext))
		} else if !pinned {
			out = append(out, fmt.Sprintf("required check %s is not pinned to App integration id %d", wantContext, appID))
		}
	}
	if wantContext != "" && (!hasDNE || dne) {
		if dne {
			out = append(out, "do_not_enforce_on_create is true on the gate required_status_checks rule")
		} else {
			out = append(out, "do_not_enforce_on_create is not explicitly false on the gate required_status_checks rule")
		}
	}
	if !hasDeletion {
		out = append(out, "deletion rule is missing")
	}
	if !hasNonFF {
		out = append(out, "non_fast_forward rule is missing")
	}
	return out
}

func ruleDoNotEnforceOnCreate(r gh.Rule) (bool, bool) {
	if len(r.Raw) == 0 {
		return false, false
	}
	var p struct {
		Parameters struct {
			DoNotEnforceOnCreate *bool `json:"do_not_enforce_on_create"`
		} `json:"parameters"`
	}
	if json.Unmarshal(r.Raw, &p) != nil || p.Parameters.DoNotEnforceOnCreate == nil {
		return false, false
	}
	return *p.Parameters.DoNotEnforceOnCreate, true
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameBoolPtr(a, b *bool) bool {
	return boolValue(a) == boolValue(b)
}

func boolValue(v *bool) bool {
	return v != nil && *v
}

// Render writes the deterministic text plan and exact commands.
func Render(w io.Writer, p Plan) error {
	var b strings.Builder
	b.WriteString("Merge Checkers enforce plan\n")
	fmt.Fprintf(&b, "org: %s\n", p.Org)
	planText := "unknown"
	if p.PlanKnown {
		planText = p.Plan
	}
	names := "none"
	if len(p.Rulesets) > 0 {
		names = strings.Join(p.Rulesets, ", ")
	}
	fmt.Fprintf(&b, "rulesets: %s (scope %s; app id %d; org plan %s)\n", names, p.Scope, p.AppID, planText)
	if p.ScopeNote != "" {
		fmt.Fprintf(&b, "scope: %s\n", p.ScopeNote)
	}
	b.WriteString("read-only: mc enforce never writes GitHub and holds no admin token; run the commands below yourself as a person with GitHub admin rights\n")

	b.WriteString("\ntargets:\n")
	if len(p.Targets) == 0 {
		b.WriteString("- none\n")
	}
	for _, t := range p.Targets {
		branches := ""
		if len(t.Branches) > 0 {
			branches = " [" + strings.Join(refNames(t.Branches), ", ") + "]"
		}
		fmt.Fprintf(&b, "- %s%s: %s (%s)\n", t.Repo, branches, t.State, t.Detail)
	}

	b.WriteString("\ncommands:\n")
	if len(p.Commands) == 0 {
		b.WriteString("- none\n")
	}
	for i, c := range p.Commands {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "# %s\n%s\n", c.Target, c.String())
	}

	b.WriteString("\nopen findings:\n")
	if len(p.Findings) == 0 {
		b.WriteString("- none\n")
	}
	for _, f := range p.Findings {
		fmt.Fprintf(&b, "- [%s] %s %s %s person_only=%t: %s | expected: %s | fix: %s\n",
			f.ID, f.Scope, f.Target, f.Status, f.PersonOnly, f.Evidence, f.Expected, f.Fix)
	}

	if len(p.Notes) > 0 {
		b.WriteString("\nnotes:\n")
		for _, n := range p.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	_, err := w.Write([]byte(b.String()))
	return err
}
