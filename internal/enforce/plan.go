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

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// Fixed ruleset and check names from docs/product.md and technical-design.md.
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
	FindingBypassUnknown   = "MC-D-004"
	FindingAppToken        = "MC-D-010"
	FindingPrivateFree     = "MC-D-011"
	FindingReadGap         = "MC-D-012"
	FindingRulesetMissing  = "MC-E-001"
	FindingRulesetUpdating = "MC-E-002"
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

// Build builds the deterministic enforce plan from read-only facts.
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
		if !ValidBranch(b) {
			return Plan{}, errors.New("enforce: invalid branch name")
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

	type repoAnalysis struct {
		facts      RepoFacts
		key        string
		blocked    bool
		personOnly bool
		unknown    bool
		branches   []string
	}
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
				f.Evidence = "the signer refused a doctor read token (the installation is suspended or the App lacks the required read permissions)"
				f.Fix = "check the App installation is not suspended and has the product read permissions, then re-run mc enforce"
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
		a.branches = repoBranches(rf, req.ExplicitBranches)
		analyses = append(analyses, a)
	}

	if req.Scope == ScopeOrg {
		orgGate := findOrgGate(req.Org, req.OrgRulesets, req.OrgRulesetsKnown, repos)
		if !req.OrgRulesetsKnown && req.OrgRulesetsErr != "" {
			addNote("organization ruleset list is unreadable with the doctor read token (" + req.OrgRulesetsErr + "); existing org rulesets are only observed through repositories they already target")
		}
		targetNames := []string{}
		branchSet := map[string]bool{}
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			targetNames = append(targetNames, a.facts.Name)
			for _, b := range a.branches {
				branchSet[b] = true
			}
		}
		if orgGate != nil {
			for _, b := range discoverBranchesFromRulesets([]gh.Ruleset{*orgGate}) {
				branchSet[b] = true
			}
		}
		branches := sortedKeys(branchSet)
		if len(targetNames) == 0 || len(branches) == 0 {
			// Every readable target was blocked; per-repo findings/targets are
			// already recorded. Keep any blocked target lines in repo order.
			out.Targets = sortedTargets(out.Targets)
			sortFindings(out.Findings)
			out.Notes = uniqueSorted(out.Notes)
			return out, nil
		}
		sort.Strings(targetNames)
		targetNames = uniqueStrings(targetNames)
		body, err := buildBody(orgGate, req.AppID, true, targetNames, branches)
		if err != nil {
			return Plan{}, err
		}
		status := StateUpToDate
		detail := "up to date"
		var cmd *Command
		if orgGate == nil {
			status = StateCreate
			detail = "create org ruleset " + RulesetName + " (POST)"
			path := "/orgs/" + req.Org + "/rulesets"
			cmd = &Command{Target: req.Org, Method: "POST", Path: path, Body: body}
			addFinding(Finding{
				ID:       FindingRulesetMissing,
				Scope:    string(req.Scope),
				Target:   req.Org,
				Severity: SeverityHigh,
				Status:   StatusFinding,
				Evidence: fmt.Sprintf("organization ruleset %s is missing; targeting %d repository(ies) on %s", RulesetName, len(targetNames), strings.Join(refNames(branches), ", ")),
				Expected: "an active merge-checkers org ruleset requires the merge-checkers check pinned to the App integration id with an empty bypass list, deletion and non_fast_forward rules",
				Fix:      "apply the POST command below as a person with organization admin rights",
			})
		} else {
			matches, bypassUnknown, diffs := compareExisting(*orgGate, body, true, req.AppID)
			if bypassUnknown {
				addNote("org ruleset " + RulesetName + ": bypass_actors are not readable with the doctor read token; verify the bypass list is empty in GitHub (person-only)")
				// Unreadable org-sourced bypass_actors cannot be verified empty:
				// keep the plan open as an unknown finding instead of reporting
				// a false up-to-date/exit 0.
				addFinding(Finding{
					ID:         FindingBypassUnknown,
					Scope:      string(req.Scope),
					Target:     req.Org,
					Severity:   SeverityHigh,
					Status:     StatusUnknown,
					Evidence:   "organization ruleset " + RulesetName + " bypass_actors are not readable with the doctor read token; the empty bypass list cannot be verified",
					Expected:   "the merge-checkers org ruleset bypass list is empty (no bypass actors and admins are enforced)",
					Fix:        "verify the bypass list is empty in the GitHub UI (person-only) and apply the PUT command if one is printed",
					PersonOnly: true,
				})
			}
			if !matches {
				status = StateUpdate
				detail = "update org ruleset " + RulesetName + " (PUT)"
				if orgGate.ID <= 0 {
					return Plan{}, errors.New("enforce: existing org ruleset has no id")
				}
				path := fmt.Sprintf("/orgs/%s/rulesets/%d", req.Org, orgGate.ID)
				cmd = &Command{Target: req.Org, Method: "PUT", Path: path, Body: body}
				addFinding(Finding{
					ID:       FindingRulesetUpdating,
					Scope:    string(req.Scope),
					Target:   req.Org,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("organization ruleset %s needs update: %s", RulesetName, strings.Join(diffs, "; ")),
					Expected: "an active merge-checkers org ruleset requires the merge-checkers check pinned to the App integration id with an empty bypass list, deletion and non_fast_forward rules and explicit target repositories",
					Fix:      "apply the PUT command below as a person with organization admin rights",
				})
			} else if bypassUnknown {
				status = StateUnknown
				detail = "bypass_actors not readable with the doctor read token"
			}
		}
		if cmd != nil {
			out.Commands = append(out.Commands, *cmd)
		}
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			out.Targets = append(out.Targets, TargetResult{
				Repo:     a.key,
				Branches: a.branches,
				State:    status,
				Detail:   detail,
			})
		}
	} else {
		for _, a := range analyses {
			if a.blocked {
				continue
			}
			existing := findRepoGate(a.facts.Rulesets)
			body, err := buildBody(existing, req.AppID, false, nil, a.branches)
			if err != nil {
				return Plan{}, err
			}
			status := StateUpToDate
			detail := "up to date"
			if existing == nil {
				status = StateCreate
				detail = "create repo ruleset " + RulesetName + " (POST)"
				path := "/repos/" + a.facts.Owner + "/" + a.facts.Name + "/rulesets"
				out.Commands = append(out.Commands, Command{Target: a.key, Method: "POST", Path: path, Body: body})
				addFinding(Finding{
					ID:       FindingRulesetMissing,
					Scope:    string(ScopeRepo),
					Target:   a.key,
					Severity: SeverityHigh,
					Status:   StatusFinding,
					Evidence: fmt.Sprintf("repository ruleset %s is missing; branches: %s", RulesetName, strings.Join(refNames(a.branches), ", ")),
					Expected: "an active merge-checkers ruleset requires the merge-checkers check pinned to the App integration id with an empty bypass list, deletion and non_fast_forward rules",
					Fix:      "apply the POST command below as a person with repository admin rights",
				})
			} else {
				matches, _, diffs := compareExisting(*existing, body, false, req.AppID)
				if !matches {
					status = StateUpdate
					detail = "update repo ruleset " + RulesetName + " (PUT)"
					if existing.ID <= 0 {
						return Plan{}, errors.New("enforce: existing repo ruleset has no id")
					}
					path := fmt.Sprintf("/repos/%s/%s/rulesets/%d", a.facts.Owner, a.facts.Name, existing.ID)
					out.Commands = append(out.Commands, Command{Target: a.key, Method: "PUT", Path: path, Body: body})
					addFinding(Finding{
						ID:       FindingRulesetUpdating,
						Scope:    string(ScopeRepo),
						Target:   a.key,
						Severity: SeverityHigh,
						Status:   StatusFinding,
						Evidence: fmt.Sprintf("repository ruleset %s needs update: %s", RulesetName, strings.Join(diffs, "; ")),
						Expected: "an active merge-checkers ruleset requires the merge-checkers check pinned to the App integration id with an empty bypass list, deletion and non_fast_forward rules",
						Fix:      "apply the PUT command below as a person with repository admin rights",
					})
				}
			}
			out.Targets = append(out.Targets, TargetResult{
				Repo:     a.key,
				Branches: a.branches,
				State:    status,
				Detail:   detail,
			})
		}
	}

	// Merge blocked targets into the same deterministic target order.
	out.Targets = sortedTargets(out.Targets)
	sortFindings(out.Findings)
	out.Notes = uniqueSorted(out.Notes)
	return out, nil
}

func sortedTargets(in []TargetResult) []TargetResult {
	sort.SliceStable(in, func(i, j int) bool { return strings.ToLower(in[i].Repo) < strings.ToLower(in[j].Repo) })
	// Keep one result per repository.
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
// ruleset ref_name conditions; wildcard and special patterns are kept as
// patterns when an existing gate ruleset is rewritten, not enumerated here.
func discoverBranchesFromRulesets(rulesets []gh.Ruleset) []string {
	set := map[string]bool{}
	for _, rs := range rulesets {
		if rs.Conditions.RefName == nil {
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

func findRepoGate(rulesets []gh.Ruleset) *gh.Ruleset {
	var found *gh.Ruleset
	for i := range rulesets {
		rs := rulesets[i]
		if rs.Name != RulesetName || isOrgSourced(rs) {
			continue
		}
		if found == nil || rs.ID < found.ID {
			cp := rs
			found = &cp
		}
	}
	return found
}

func findOrgGate(org string, orgRulesets []gh.Ruleset, orgKnown bool, repos []RepoFacts) *gh.Ruleset {
	byID := map[int64]gh.Ruleset{}
	if orgKnown {
		for _, rs := range orgRulesets {
			if rs.Name == RulesetName {
				byID[rs.ID] = rs
			}
		}
	}
	for _, rf := range repos {
		for _, rs := range rf.Rulesets {
			if rs.Name == RulesetName && isOrgSourced(rs) {
				if _, seen := byID[rs.ID]; !seen {
					byID[rs.ID] = rs
				}
			}
		}
	}
	var best *gh.Ruleset
	for _, rs := range byID {
		if best == nil || rs.ID < best.ID {
			cp := rs
			best = &cp
		}
	}
	return best
}

// buildBody builds the full POST/PUT ruleset body, preserving unrelated rules
// and fields from an existing gate ruleset when present.
func buildBody(existing *gh.Ruleset, appID int64, orgScope bool, targetRepoNames, branches []string) ([]byte, error) {
	body := rulesetBody{
		Name:         RulesetName,
		Target:       TargetBranch,
		Enforcement:  Enforcement,
		BypassActors: []BypassActor{},
		Conditions: conditions{
			RefName: refNameCondition{Include: []string{}, Exclude: []string{}},
		},
	}
	if orgScope {
		body.Conditions.RepositoryName = &repoNameCondition{Include: []string{}, Exclude: []string{}}
	}

	// Protected branch refs: explicit refs for every known branch plus any
	// existing include patterns (wildcards/~ALL/~DEFAULT_BRANCH) so unrelated
	// coverage is never narrowed. ~DEFAULT_BRANCH is preserved because it also
	// covers other targeted repositories whose default branches differ from the
	// repositories in this run.
	//
	// Existing excludes are deliberately not carried forward: on a gate ruleset
	// an exclude can defeat an include (for example excluding refs/heads/main
	// or refs/heads/*), leaving protected branches unprotected while a naive
	// comparison would call the ruleset up to date. Dropping them only broadens
	// coverage, and compareExisting reports the drift so a PUT closes the hole.
	refSet := map[string]bool{}
	for _, b := range branches {
		refSet["refs/heads/"+b] = true
	}
	if existing != nil && existing.Conditions.RefName != nil {
		for _, p := range existing.Conditions.RefName.Include {
			if strings.HasPrefix(p, "refs/heads/") && !strings.ContainsAny(p, "*?") {
				b := strings.TrimPrefix(p, "refs/heads/")
				if ValidBranch(b) {
					refSet["refs/heads/"+b] = true
					continue
				}
			}
			refSet[p] = true
		}
	}
	body.Conditions.RefName.Include = sortedKeys(refSet)
	body.Conditions.RefName.Exclude = []string{}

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
		// Existing repository_name exclusions and the protected flag are not
		// carried forward for the same reason as ref_name excludes: either can
		// drop a target repository from the gate. Leaving protected unset
		// (false) targets all included repositories, including unprotected ones.
		body.Conditions.RepositoryName.Include = sortedKeys(repoSet)
		body.Conditions.RepositoryName.Exclude = []string{}
		body.Conditions.RepositoryName.Protected = nil
	}

	rules, err := mergeRules(existing, appID)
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

func mergeRules(existing *gh.Ruleset, appID int64) ([]json.RawMessage, error) {
	hasDeletion := false
	hasNonFF := false
	var strict bool
	checks := []ruleCheck{}
	other := []json.RawMessage{}

	if existing != nil {
		for _, r := range existing.Rules {
			switch r.Type {
			case "deletion":
				hasDeletion = true
			case "non_fast_forward":
				hasNonFF = true
			case "required_status_checks":
				if r.RequiredChecks != nil {
					if r.RequiredChecks.Strict {
						strict = true
					}
					for _, c := range r.RequiredChecks.Checks {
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
	// Pin merge-checkers to the App integration id, replacing any existing
	// merge-checkers entries, and keep other required checks in order.
	pinned := false
	merged := make([]ruleCheck, 0, len(checks)+1)
	for _, c := range checks {
		if c.Context == CheckContext {
			if pinned {
				continue
			}
			id := appID
			merged = append(merged, ruleCheck{Context: CheckContext, IntegrationID: &id})
			pinned = true
			continue
		}
		merged = append(merged, c)
	}
	if !pinned {
		id := appID
		merged = append(merged, ruleCheck{Context: CheckContext, IntegrationID: &id})
	}
	// The gate's own required check must be enforced on newly created branches
	// and commits; never carry an existing do_not_enforce_on_create=true (or
	// omitted) value forward.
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
	deletionRule := json.RawMessage(`{"type":"deletion"}`)
	nonFFRule := json.RawMessage(`{"type":"non_fast_forward"}`)

	_ = hasDeletion
	_ = hasNonFF
	out := make([]json.RawMessage, 0, 3+len(other))
	out = append(out, deletionRule, nonFFRule, requiredRule)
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
	// Minimal fallback for typed rules without Raw.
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

// canonicalJSON compacts JSON with deterministic map key ordering and keeps
// numbers exact.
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

// compareExisting compares an existing gate ruleset with the desired body.
// bypassUnknown is true when an org-sourced bypass_actors field is hidden from
// the read token; it is ignored for equality so no redundant PUT is emitted,
// but Build reports it as an open unknown finding instead of a false ok.
func compareExisting(existing gh.Ruleset, desiredJSON []byte, orgScope bool, appID int64) (matches, bypassUnknown bool, diffs []string) {
	var desired rulesetBody
	if err := json.Unmarshal(desiredJSON, &desired); err != nil {
		return false, false, []string{"desired body is invalid"}
	}
	conflicts := []string{}
	if existing.Name != RulesetName {
		conflicts = append(conflicts, "name is not "+RulesetName)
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

	// ref_name conditions.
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

	// Rules compare canonically in order (the desired order is canonical).
	existingRules := make([]string, 0, len(existing.Rules))
	for _, r := range existing.Rules {
		raw, err := ruleRaw(r)
		if err != nil {
			conflicts = append(conflicts, "existing rules are unreadable")
			existingRules = nil
			break
		}
		existingRules = append(existingRules, string(raw))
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
		// Describe the important managed-rule drift rather than only "rules differ".
		details := ruleDriftDetails(existing, appID)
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

func ruleDriftDetails(existing gh.Ruleset, appID int64) []string {
	out := []string{}
	hasDeletion, hasNonFF := false, false
	pinned := false
	hasMerge := false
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
						hasMerge = true
						if c.IntegrationID != nil && *c.IntegrationID == appID {
							pinned = true
						}
					}
				}
			} else if v, present := ruleDoNotEnforceOnCreate(r); present {
				hasDNE = true
				dne = v
			}
		}
	}
	if !hasMerge {
		out = append(out, "required check merge-checkers is missing")
	} else if !pinned {
		out = append(out, fmt.Sprintf("required check merge-checkers is not pinned to App integration id %d", appID))
	}
	if hasMerge && (!hasDNE || dne) {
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
	fmt.Fprintf(&b, "ruleset: %s (scope %s; app id %d; org plan %s)\n", RulesetName, p.Scope, p.AppID, planText)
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
