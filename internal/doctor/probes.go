package doctor

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// Token is a doctor-purpose read token and its returned permissions.
type Token struct {
	Value       string
	Permissions map[string]string
	Repository  string
}

// TokenErrorKind classifies a sanitized signer token failure.
type TokenErrorKind string

const (
	TokenNotFound    TokenErrorKind = "not_found"
	TokenRefused     TokenErrorKind = "refused"
	TokenUnavailable TokenErrorKind = "unavailable"
)

// TokenError carries a sanitized token-mint failure.
type TokenError struct {
	Kind   TokenErrorKind
	Detail string
}

func (e *TokenError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return e.Detail
	}
	return string(e.Kind)
}

// TokenSource mints one doctor-purpose read token per repository through the
// signer. The CLI implements it with the existing signer doctor purpose.
type TokenSource interface {
	MintDoctorToken(ctx context.Context, repo string) (Token, error)
}

// Request is one mc doctor run over a repository and branch set.
type Request struct {
	Org      string
	Repo     string // owner/name; empty runs org-level checks only
	Branches []string
	AppID    int64
	Client   *gh.Client
	Tokens   TokenSource
}

var (
	orgSegmentPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	branchNamePattern  = regexp.MustCompile(`^[A-Za-z0-9/._-]{1,255}$`)
	doctorReadPermSet  = []string{"contents", "pull_requests", "members", "administration", "organization_administration", "organization_rulesets"}
	doctorAllowedPerms = map[string]bool{"contents": true, "pull_requests": true, "members": true, "administration": true, "organization_administration": true, "organization_rulesets": true, "metadata": true}
)

// ValidOrg reports whether org is a safe organization login segment.
func ValidOrg(org string) bool {
	return orgSegmentPattern.MatchString(org) && org != "." && org != ".."
}

// ValidRepo reports whether repo is owner/name with safe segments.
func ValidRepo(repo string) bool {
	if strings.Count(repo, "/") != 1 {
		return false
	}
	owner, name, _ := strings.Cut(repo, "/")
	return ValidOrg(owner) && ValidOrg(name)
}

// ValidBranch reports whether branch is a safe branch name for URL paths.
func ValidBranch(branch string) bool {
	return branchNamePattern.MatchString(branch) && !strings.Contains(branch, "..") && branch != "." && branch != ".."
}

var (
	expectedProtectionPresent = "an active ruleset or branch protection applies to the branch"
	expectedRequiredCheck     = "the required per-branch status check context merge-checkers/<encoded branch> is configured"
	expectedCheckPinned       = "the per-branch merge-checkers/<encoded branch> required check is pinned to the App integration id"
	expectedBypassEmpty       = "the bypass list is empty (no bypass actors and admins are enforced)"
	expectedForceDeletion     = "force pushes and branch deletion are blocked (non_fast_forward and deletion rules, or branch protection)"
	expectedAppInstallation   = "the App is installed on the repository, not suspended, and a read-only doctor token can be minted"
	expectedPrivateFree       = "the repository can be gated (public repository or Team/Enterprise plan)"
	expectedOrgRepoScope      = "org plan and applicable ruleset fields are readable with the doctor read token"
	expectedLegacyCheck       = "the legacy plain merge-checkers check is not required"
	expectedBranchCheckScope  = "each ruleset covers one branch and requires that branch's own merge-checkers/<branch> check"
)

// Run builds the deterministic mc-doctor-report-v1 report for req.
func Run(ctx context.Context, req Request) (Report, error) {
	if req.Client == nil {
		return Report{}, errors.New("doctor: GitHub client is required")
	}
	if req.Tokens == nil {
		return Report{}, errors.New("doctor: token source is required")
	}
	if !ValidOrg(req.Org) {
		return Report{}, errors.New("doctor: valid org is required")
	}
	if req.Repo == "" {
		req.Branches = sortBranches(req.Branches)
		return Report{Schema: ReportSchema, Findings: []ReportFinding{{
			ID:       ProbeOrgRepoScope,
			Scope:    ScopeOrg,
			Target:   req.Org,
			Severity: SeverityLow,
			Status:   StatusUnknown,
			Evidence: "no repository selected; the per-repo doctor read token cannot list organization repositories",
			Expected: expectedOrgRepoScope,
			Fix:      "pass --repo OWNER/REPO for the repository to diagnose",
		}}}, nil
	}
	if !ValidRepo(req.Repo) {
		return Report{}, errors.New("doctor: repository must be OWNER/REPO")
	}
	owner, name, _ := strings.Cut(req.Repo, "/")
	if !strings.EqualFold(owner, req.Org) {
		return Report{}, errors.New("doctor: repository must belong to the organization")
	}
	if len(req.Branches) > 0 {
		for _, b := range req.Branches {
			if !ValidBranch(b) {
				return Report{}, fmt.Errorf("doctor: invalid branch name")
			}
		}
	}
	branches := sortBranches(req.Branches)
	targetRepo := owner + "/" + name
	findings := make([]ReportFinding, 0, 16)

	add := func(f ReportFinding) { findings = append(findings, f) }
	unknownBranchProbes := func(branchTarget, evidence string) {
		add(ReportFinding{ID: ProbeProtectionPresent, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityHigh, Status: StatusUnknown, Evidence: evidence, Expected: expectedProtectionPresent, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
		add(ReportFinding{ID: ProbeRequiredCheck, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityHigh, Status: StatusUnknown, Evidence: evidence, Expected: expectedRequiredCheck, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
		add(ReportFinding{ID: ProbeCheckPinned, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityHigh, Status: StatusUnknown, Evidence: evidence, Expected: expectedCheckPinned, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
		add(ReportFinding{ID: ProbeBypassEmpty, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityHigh, Status: StatusUnknown, Evidence: evidence, Expected: expectedBypassEmpty, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
		add(ReportFinding{ID: ProbeForceAndDeletion, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityMedium, Status: StatusUnknown, Evidence: evidence, Expected: expectedForceDeletion, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
		add(ReportFinding{ID: ProbeLegacyCheck, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityHigh, Status: StatusUnknown, Evidence: evidence, Expected: expectedLegacyCheck, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
		add(ReportFinding{ID: ProbeBranchCheckScope, Scope: ScopeRepo, Target: branchTarget, Severity: SeverityHigh, Status: StatusUnknown, Evidence: evidence, Expected: expectedBranchCheckScope, Fix: "fix the doctor read token or GitHub read access and re-run mc doctor"})
	}

	// MC-D-010: mint the existing signer doctor-purpose token for this repo.
	tok, mintErr := req.Tokens.MintDoctorToken(ctx, targetRepo)
	if mintErr != nil {
		kind := TokenUnavailable
		var te *TokenError
		if errors.As(mintErr, &te) {
			kind = te.Kind
		}
		status := StatusUnknown
		evidence := "the signer could not be reached to mint a doctor read token"
		fix := "check MC_SIGNER_URL and the signer role, then re-run mc doctor"
		switch kind {
		case TokenUnavailable:
			if te != nil && te.Detail != "" {
				evidence = te.Detail
			}
		case TokenNotFound:
			status = StatusFinding
			evidence = "the App is not installed on " + targetRepo
			fix = "install the GitHub App on the repository's organization, covering this repository, then re-run mc doctor"
		case TokenRefused:
			status = StatusFinding
			evidence = "the signer refused a doctor read token (the installation is suspended, or the existing App installation has not approved the Organization permissions → Rulesets (organization_rulesets: read) grant; see docs/runbooks/github-app-permissions.md)"
			fix = "approve Organization permissions → Rulesets (organization_rulesets: read) for the App installation (see docs/runbooks/github-app-permissions.md), check it is not suspended, then re-run mc doctor"
		}
		add(ReportFinding{ID: ProbeAppInstallation, Scope: ScopeRepo, Target: targetRepo, Severity: SeverityHigh, Status: status, Evidence: evidence, Expected: expectedAppInstallation, Fix: fix})
		add(ReportFinding{ID: ProbePrivateFree, Scope: ScopeRepo, Target: targetRepo, Severity: SeverityHigh, Status: StatusUnknown, Evidence: "not checked: doctor read token unavailable", Expected: expectedPrivateFree, Fix: "fix the MC-D-010 finding first"})
		add(ReportFinding{ID: ProbeOrgRepoScope, Scope: ScopeOrg, Target: req.Org, Severity: SeverityLow, Status: StatusUnknown, Evidence: "not checked: doctor read token unavailable", Expected: expectedOrgRepoScope, Fix: "fix the MC-D-010 finding first"})
		if len(branches) == 0 {
			unknownBranchProbes(targetRepo, "not checked: doctor read token unavailable")
		} else {
			for _, b := range branches {
				unknownBranchProbes(targetRepo+"@"+b, "not checked: doctor read token unavailable")
			}
		}
		SortFindings(findings)
		return Report{Schema: ReportSchema, Findings: findings}, nil
	}
	tokenValue := tok.Value
	tok.Value = ""
	installation, err := req.Client.InstallationClient(tokenValue)
	tokenValue = ""
	if err != nil {
		return Report{}, errors.New("doctor: could not create GitHub read client")
	}
	defer installation.Clear()

	// MC-D-010: App installation, suspension and returned permissions.
	appFinding := evaluateAppToken(targetRepo, tok.Permissions)
	add(appFinding)

	// Repository metadata, org plan, and applicable rulesets.
	repoInfo, repoErr := installation.GetRepo(ctx, owner, name)
	orgInfo, orgErr := installation.GetOrg(ctx, req.Org)
	plan := ""
	planKnown := false
	if orgErr == nil && orgInfo.Plan != nil {
		switch p := strings.ToLower(strings.TrimSpace(orgInfo.Plan.Name)); p {
		case "free", "team", "enterprise":
			plan = p
			planKnown = true
		}
	}
	// MC-D-011: private Free repository is ungatable and person-only.
	add(evaluatePrivateFree(targetRepo, repoInfo, repoErr, plan, planKnown, orgErr))

	var rulesets []gh.Ruleset
	var rulesetsErr error
	var rulesetGaps []string
	if repoErr == nil {
		list, _, listErr := installation.ListRepoRulesets(ctx, owner, name, true)
		if listErr != nil {
			rulesetsErr = listErr
		} else {
			rulesets = make([]gh.Ruleset, 0, len(list))
			for _, rs := range list {
				// GitHub returns empty conditions for repository/tag/push
				// rulesets; they do not apply to branches and must not count
				// as an incomplete branch ruleset.
				if rs.Target != "" && rs.Target != "branch" {
					continue
				}
				// Read every branch ruleset detail through the repo route
				// (includes_parents=true for org-sourced rulesets): it accepts
				// metadata/administration read, unlike the org route which
				// needs organization_rulesets read or org-admin write.
				includesParents := rs.SourceType == "Organization" || rs.SourceType == "Enterprise"
				detail, _, detailErr := installation.GetRepoRuleset(ctx, owner, name, rs.ID, includesParents)
				if detailErr == nil && !detail.FullyRead() {
					detailErr = errRulesetDetailIncomplete
				}
				if detailErr != nil {
					rulesetGaps = append(rulesetGaps, fmt.Sprintf("ruleset %d (%q) is unreadable or incomplete (%s)", rs.ID, rs.Name, readGapReason(detailErr)))
					continue
				}
				rulesets = append(rulesets, detail)
			}
			sort.Strings(rulesetGaps)
		}
	}

	if len(branches) == 0 {
		if repoErr == nil && repoInfo.DefaultBranch != "" {
			branches = []string{repoInfo.DefaultBranch}
		}
	}
	if len(branches) == 0 {
		// No branch known (repo metadata read failed): emit one unknown set
		// targeted at the repo so the closed probe set never omits probes.
		evidence := "not checked: repository metadata unavailable (" + readGapReason(repoErr) + ")"
		unknownBranchProbes(targetRepo, evidence)
	} else if repoErr != nil {
		evidence := "not checked: repository metadata unavailable (" + readGapReason(repoErr) + ")"
		for _, b := range branches {
			unknownBranchProbes(targetRepo+"@"+b, evidence)
		}
	} else {
		for _, branch := range branches {
			branchFindings := evaluateBranch(ctx, installation, targetRepo, owner, name, branch, repoInfo, plan, planKnown, req.AppID, rulesets, rulesetsErr, rulesetGaps)
			findings = append(findings, branchFindings...)
		}
	}

	// MC-D-012: org/repo scope and org-sourced read gaps.
	add(evaluateScope(req.Org, plan, planKnown, orgErr, repoErr, rulesets, rulesetsErr, rulesetGaps))

	SortFindings(findings)
	return Report{Schema: ReportSchema, Findings: findings}, nil
}

func sortBranches(branches []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(branches))
	for _, b := range branches {
		if seen[b] {
			continue
		}
		seen[b] = true
		out = append(out, b)
	}
	sort.Strings(out)
	return out
}

func evaluateAppToken(targetRepo string, perms map[string]string) ReportFinding {
	f := ReportFinding{ID: ProbeAppInstallation, Scope: ScopeRepo, Target: targetRepo, Severity: SeverityHigh, Expected: expectedAppInstallation}
	if len(perms) == 0 {
		f.Status = StatusFinding
		f.Evidence = "the doctor token response has no permissions"
		f.Fix = "check the signer doctor purpose and App permissions, then re-run mc doctor"
		return f
	}
	keys := make([]string, 0, len(perms))
	for k := range perms {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	missing := []string{}
	overbroad := false
	display := make([]string, 0, len(keys))
	for _, k := range keys {
		level := strings.ToLower(perms[k])
		if level != "read" || !doctorAllowedPerms[k] {
			if k != "metadata" || level != "read" {
				overbroad = true
			}
		}
		display = append(display, k+"="+level)
	}
	for _, reqKey := range doctorReadPermSet {
		if strings.ToLower(perms[reqKey]) != "read" {
			missing = append(missing, reqKey)
		}
	}
	sort.Strings(missing)
	if overbroad {
		f.Status = StatusFinding
		f.Evidence = "the doctor token has permissions outside the read-only doctor set: " + strings.Join(display, ", ")
		f.Fix = "fix the signer doctor purpose so it returns only read-only doctor permissions"
		return f
	}
	if len(missing) > 0 {
		f.Status = StatusFinding
		f.Evidence = "the App installation is missing required read permissions: " + strings.Join(missing, ", ") + " (Organization permissions → Rulesets; see docs/runbooks/github-app-permissions.md)"
		f.Fix = "grant the product App read permissions, approve the Organization permissions → Rulesets (organization_rulesets: read) grant for existing installations (see docs/runbooks/github-app-permissions.md), then re-run mc doctor"
		return f
	}
	f.Status = StatusOK
	f.Evidence = "App installation is active; doctor token permissions: " + strings.Join(display, ", ")
	f.Fix = ""
	return f
}

func evaluatePrivateFree(targetRepo string, repo gh.RepoInfo, repoErr error, plan string, planKnown bool, orgErr error) ReportFinding {
	f := ReportFinding{ID: ProbePrivateFree, Scope: ScopeRepo, Target: targetRepo, Severity: SeverityHigh, Expected: expectedPrivateFree}
	if repoErr != nil {
		f.Status = StatusUnknown
		f.Evidence = "not checked: repository metadata unavailable (" + readGapReason(repoErr) + ")"
		f.Fix = "fix the repository read permission and re-run mc doctor"
		return f
	}
	if !planKnown {
		f.Status = StatusUnknown
		if orgErr != nil {
			f.Evidence = "not checked: organization plan unavailable (" + readGapReason(orgErr) + ")"
		} else {
			f.Evidence = "not checked: organization plan is not visible to the doctor read token"
		}
		f.Fix = "run mc init with the one-time admin token to check the plan, or confirm the org plan in GitHub"
		return f
	}
	visibility := "public"
	if repo.Private {
		visibility = "private"
	}
	if plan == "free" && repo.Private {
		f.Status = StatusFinding
		f.PersonOnly = true
		f.Evidence = "org plan free and repository is private: rulesets are unavailable, so this repository cannot be gated"
		f.Fix = "org Settings → Billing and licensing → Upgrade to Team (making the repo public is the person's own choice and cannot be undone)"
		return f
	}
	f.Status = StatusOK
	if plan == "free" {
		f.Evidence = "org plan free, repository " + visibility + ": public repository rulesets are available"
	} else {
		f.Evidence = "org plan " + plan + ", repository " + visibility + ": gatable"
	}
	f.Fix = ""
	return f
}

func evaluateScope(org, plan string, planKnown bool, orgErr, repoErr error, rulesets []gh.Ruleset, rulesetsErr error, rulesetGaps []string) ReportFinding {
	f := ReportFinding{ID: ProbeOrgRepoScope, Scope: ScopeOrg, Target: org, Severity: SeverityLow, Expected: expectedOrgRepoScope}
	hidden := 0
	repoCount, orgCount := 0, 0
	for _, rs := range rulesets {
		if rs.SourceType == "Organization" || rs.SourceType == "Enterprise" {
			orgCount++
			if rs.BypassActors == nil {
				hidden++
			}
		} else {
			repoCount++
		}
	}
	switch {
	case repoErr != nil:
		f.Status = StatusUnknown
		f.Evidence = "repository metadata unavailable (" + readGapReason(repoErr) + ")"
		f.Fix = "fix the repository read permission and re-run mc doctor"
	case rulesetsErr != nil:
		f.Status = StatusUnknown
		f.Evidence = "applicable rulesets unavailable (" + readGapReason(rulesetsErr) + ")"
		f.Fix = "confirm the ruleset read permission and org plan, then re-run mc doctor"
	case len(rulesetGaps) > 0:
		f.Status = StatusUnknown
		f.Evidence = "ruleset read gap: " + strings.Join(rulesetGaps, "; ")
		f.Fix = "fix the ruleset read gap or review the ruleset in the GitHub UI, then re-run mc doctor"
	case !planKnown:
		f.Status = StatusUnknown
		if orgErr != nil {
			f.Evidence = "organization plan unavailable (" + readGapReason(orgErr) + ")"
		} else {
			f.Evidence = "organization plan is not visible to the doctor read token"
		}
		f.Fix = "review org-sourced settings in GitHub; mc doctor cannot verify fields hidden from a read token"
	case hidden > 0:
		f.Status = StatusUnknown
		f.Evidence = fmt.Sprintf("org plan %s; %d repo ruleset(s), %d org-sourced ruleset(s); org-sourced fields (bypass_actors) are not readable with the doctor read token", plan, repoCount, orgCount)
		f.Fix = "review org-sourced rulesets in the GitHub UI (person-only); mc doctor never reports them as ok without readable fields"
	default:
		f.Status = StatusOK
		f.Evidence = fmt.Sprintf("org plan %s; %d repo ruleset(s), %d org-sourced ruleset(s); readable with includes_parents=true", plan, repoCount, orgCount)
		f.Fix = ""
	}
	return f
}

type requiredEntry struct {
	source      string // "ruleset", "branch rules", "branch protection"
	context     string
	integration *int64
}

func evaluateBranch(ctx context.Context, ic *gh.InstallationClient, targetRepo, owner, name, branch string, repoInfo gh.RepoInfo, plan string, planKnown bool, appID int64, rulesets []gh.Ruleset, rulesetsErr error, rulesetGaps []string) []ReportFinding {
	target := targetRepo + "@" + branch
	out := make([]ReportFinding, 0, 7)
	planPrivateFree := planKnown && plan == "free" && repoInfo.Private

	rulesetGapParts := []string{}
	if rulesetsErr != nil {
		if planPrivateFree && gh.IsForbidden(rulesetsErr) {
			rulesetGapParts = append(rulesetGapParts, "rulesets are unavailable for a private repository on the Free plan")
		} else {
			rulesetGapParts = append(rulesetGapParts, "applicable rulesets unavailable ("+readGapReason(rulesetsErr)+")")
		}
	}
	rulesetGapParts = append(rulesetGapParts, rulesetGaps...)
	hasRulesetGap := len(rulesetGapParts) > 0
	rulesetGapEvidence := "not checked: " + strings.Join(rulesetGapParts, "; ")

	branchRules, _, rulesErr := ic.GetBranchRules(ctx, owner, name, branch)
	bp, _, protErr := ic.GetBranchProtection(ctx, owner, name, branch)
	var protection *gh.BranchProtection
	if protErr == nil {
		p := bp
		protection = &p
	} else if gh.IsNotFound(protErr) {
		protErr = nil
	}
	gapParts := []string{}
	if rulesErr != nil {
		if planPrivateFree && gh.IsForbidden(rulesErr) {
			gapParts = append(gapParts, "branch rules are unavailable for a private repository on the Free plan")
		} else {
			gapParts = append(gapParts, "branch rules unavailable ("+readGapReason(rulesErr)+")")
		}
	}
	if protErr != nil {
		if planPrivateFree && gh.IsForbidden(protErr) {
			gapParts = append(gapParts, "branch protection is unavailable for a private repository on the Free plan")
		} else {
			gapParts = append(gapParts, "branch protection unavailable ("+readGapReason(protErr)+")")
		}
	}
	hasGap := len(gapParts) > 0
	gapEvidence := "not checked: " + strings.Join(gapParts, "; ")

	matching := matchingBranchRulesets(rulesets, repoInfo, branch)
	rulesFromRulesets := collectRules(matching)

	// MC-D-001 protection present.
	f1 := ReportFinding{ID: ProbeProtectionPresent, Scope: ScopeRepo, Target: target, Severity: SeverityHigh, Expected: expectedProtectionPresent}
	if protection == nil && len(branchRules) == 0 && len(rulesFromRulesets) == 0 {
		if hasGap {
			f1.Status = StatusUnknown
			f1.Evidence = gapEvidence
			f1.Fix = "fix the read gap and re-run mc doctor"
		} else {
			f1.Status = StatusFinding
			f1.Evidence = "no active ruleset rules or branch protection apply to the branch"
			f1.Fix = "run mc enforce for this repository/branch and apply the generated gh api commands"
		}
	} else if hasGap {
		f1.Status = StatusUnknown
		f1.Evidence = gapEvidence
		f1.Fix = "fix the read gap and re-run mc doctor"
	} else {
		f1.Status = StatusOK
		if protection != nil && len(branchRules) == 0 && len(rulesFromRulesets) == 0 {
			f1.Evidence = "branch protection present"
		} else {
			f1.Evidence = fmt.Sprintf("protection present (%d effective rule(s), %d applicable ruleset(s))", len(branchRules)+len(rulesFromRulesets), len(matching))
		}
	}
	out = append(out, f1)

	// Required check entries from effective branch rules, rulesets, and branch protection.
	entries := []requiredEntry{}
	if rulesErr == nil {
		entries = append(entries, requiredFromRules(branchRules, "branch rules")...)
	}
	entries = append(entries, requiredFromRules(rulesFromRulesets, "ruleset")...)
	if protection != nil && protection.RequiredStatusChecks != nil {
		for _, c := range protection.RequiredStatusChecks.Checks {
			entries = append(entries, requiredEntry{source: "branch protection", context: c.Context, integration: c.IntegrationID})
		}
	}
	requiredContext := checkname.ContextFor(branch)
	mergeEntries := make([]requiredEntry, 0, len(entries))
	plainEntries := make([]requiredEntry, 0)
	for _, e := range entries {
		if e.source == "" {
			continue
		}
		if requiredContext != "" && e.context == requiredContext {
			mergeEntries = append(mergeEntries, e)
		}
		if e.context == "merge-checkers" {
			plainEntries = append(plainEntries, e)
		}
	}

	// MC-D-002 required per-branch merge-checkers/<branch> check.
	f2 := ReportFinding{ID: ProbeRequiredCheck, Scope: ScopeRepo, Target: target, Severity: SeverityHigh, Expected: expectedRequiredCheck}
	if requiredContext == "" {
		f2.Status = StatusFinding
		f2.Evidence = "branch name cannot be encoded within the check context length limit"
		f2.Fix = "rename the branch to a shorter name and run mc enforce for this repository/branch"
	} else if len(mergeEntries) == 0 {
		if hasGap {
			f2.Status = StatusUnknown
			f2.Evidence = gapEvidence
			f2.Fix = "fix the read gap and re-run mc doctor"
		} else {
			f2.Status = StatusFinding
			f2.Evidence = "required status check " + requiredContext + " is not configured"
			f2.Fix = "run mc enforce for this repository/branch and apply the generated gh api commands"
		}
	} else if hasGap {
		f2.Status = StatusUnknown
		f2.Evidence = gapEvidence
		f2.Fix = "fix the read gap and re-run mc doctor"
	} else {
		f2.Status = StatusOK
		f2.Evidence = fmt.Sprintf("required status check %s is configured (%d entry/entries)", requiredContext, len(mergeEntries))
	}
	out = append(out, f2)

	// MC-D-003 pinned to App integration id. An unpinned entry seen in a
	// readable source is a definite finding even with a read gap.
	f3 := ReportFinding{ID: ProbeCheckPinned, Scope: ScopeRepo, Target: target, Severity: SeverityHigh, Expected: expectedCheckPinned}
	if requiredContext == "" {
		f3.Status = StatusUnknown
		f3.Evidence = "not checked: branch check context cannot be encoded"
		f3.Fix = "rename the branch to a shorter name and re-run mc doctor"
	} else if len(mergeEntries) == 0 {
		f3.Status = StatusUnknown
		f3.Evidence = "not checked: " + requiredContext + " is not required"
		f3.Fix = "configure the required " + requiredContext + " check first"
	} else if appID <= 0 {
		f3.Status = StatusUnknown
		f3.Evidence = "not checked: App integration id is unavailable (set MC_GITHUB_APP_ID)"
		f3.Fix = "set MC_GITHUB_APP_ID to the App id used by the installation and re-run mc doctor"
	} else {
		allPinned := true
		unpinnedSources := []string{}
		for _, e := range mergeEntries {
			if e.integration == nil || *e.integration != appID {
				allPinned = false
				unpinnedSources = append(unpinnedSources, e.source)
			}
		}
		if !allPinned {
			sort.Strings(unpinnedSources)
			f3.Status = StatusFinding
			f3.Evidence = fmt.Sprintf("%s is not pinned to App integration id %d (%s)", requiredContext, appID, strings.Join(uniqueStrings(unpinnedSources), ", "))
			f3.Fix = "run mc enforce to generate the ruleset command pinned to the App integration id"
		} else if hasGap {
			f3.Status = StatusUnknown
			f3.Evidence = gapEvidence
			f3.Fix = "fix the read gap and re-run mc doctor"
		} else {
			f3.Status = StatusOK
			f3.Evidence = fmt.Sprintf("%s is pinned to App integration id %d", requiredContext, appID)
		}
	}
	out = append(out, f3)

	// MC-D-004 bypass list empty (person-only fix).
	f4 := ReportFinding{ID: ProbeBypassEmpty, Scope: ScopeRepo, Target: target, Severity: SeverityHigh, Expected: expectedBypassEmpty}
	bypassCount := 0
	hidden := 0
	for _, rs := range matching {
		if rs.BypassActors == nil {
			hidden++
			continue
		}
		bypassCount += len(*rs.BypassActors)
	}
	bpBypass := false
	bpEnforceUnknown := false
	if protection != nil {
		if protection.BypassAllowanceUsers+protection.BypassAllowanceTeams+protection.BypassAllowanceApps > 0 {
			bpBypass = true
		}
		if protection.EnforceAdmins == nil {
			bpEnforceUnknown = true
		} else if !*protection.EnforceAdmins {
			bpBypass = true
		}
	}
	hiddenBypass := hidden > 0 || bpEnforceUnknown || hasRulesetGap || protErr != nil
	if bypassCount > 0 || bpBypass {
		f4.Status = StatusFinding
		f4.PersonOnly = true
		parts := []string{}
		if bypassCount > 0 {
			parts = append(parts, fmt.Sprintf("%d bypass actor(s) in applicable rulesets", bypassCount))
		}
		if bpBypass {
			parts = append(parts, "branch protection allows bypassing required checks or admins")
		}
		f4.Evidence = "bypass list is not empty: " + strings.Join(parts, "; ")
		f4.Fix = "remove bypass actors and admin bypass in GitHub (person-only; agents never change bypass lists)"
	} else if hiddenBypass {
		f4.Status = StatusUnknown
		switch {
		case hidden > 0:
			f4.Evidence = "org-sourced ruleset fields (bypass_actors) are not readable with the doctor read token"
			f4.Fix = "review org-sourced rulesets in the GitHub UI (person-only); mc doctor never reports them as ok without readable fields"
		case bpEnforceUnknown:
			f4.Evidence = "branch protection admin enforcement is unreadable"
			f4.Fix = "review branch protection in the GitHub UI and re-run mc doctor"
		case hasRulesetGap:
			f4.Evidence = rulesetGapEvidence
			f4.Fix = "fix the read gap and re-run mc doctor"
		default:
			f4.Evidence = "branch protection unavailable (" + readGapReason(protErr) + ")"
			f4.Fix = "fix the read gap and re-run mc doctor"
		}
	} else {
		f4.Status = StatusOK
		f4.Evidence = "bypass list is empty"
	}
	out = append(out, f4)

	// MC-D-005 force pushes and deletion blocked.
	f5 := ReportFinding{ID: ProbeForceAndDeletion, Scope: ScopeRepo, Target: target, Severity: SeverityMedium, Expected: expectedForceDeletion}
	hasDeletion := false
	hasNonFF := false
	allRules := append(append([]gh.Rule(nil), branchRules...), rulesFromRulesets...)
	for _, r := range allRules {
		switch r.Type {
		case "deletion":
			hasDeletion = true
		case "non_fast_forward":
			hasNonFF = true
		}
	}
	if protection != nil {
		if protection.AllowDeletions != nil && !*protection.AllowDeletions {
			hasDeletion = true
		}
		if protection.AllowForcePushes != nil && !*protection.AllowForcePushes {
			hasNonFF = true
		}
	}
	if hasGap {
		f5.Status = StatusUnknown
		f5.Evidence = gapEvidence
		f5.Fix = "fix the read gap and re-run mc doctor"
	} else if hasDeletion && hasNonFF {
		f5.Status = StatusOK
		f5.Evidence = "non_fast_forward (force push) and deletion are blocked"
	} else {
		missing := []string{}
		if !hasNonFF {
			missing = append(missing, "non_fast_forward (force push)")
		}
		if !hasDeletion {
			missing = append(missing, "deletion")
		}
		f5.Status = StatusFinding
		f5.Evidence = "missing rules: " + strings.Join(missing, ", ")
		f5.Fix = "run mc enforce to generate the ruleset command with non_fast_forward and deletion rules"
	}
	out = append(out, f5)

	// MC-D-013 old plain merge-checkers name is still required.
	f6 := ReportFinding{ID: ProbeLegacyCheck, Scope: ScopeRepo, Target: target, Severity: SeverityHigh, Expected: expectedLegacyCheck}
	if len(plainEntries) > 0 {
		f6.Status = StatusFinding
		f6.Evidence = fmt.Sprintf("legacy plain required status check merge-checkers is still required (%d entry/entries)", len(plainEntries))
		f6.Fix = "run mc enforce for every repository and branch the old merge-checkers ruleset covers and apply the generated commands to drop the plain check"
	} else if hasGap {
		f6.Status = StatusUnknown
		f6.Evidence = gapEvidence
		f6.Fix = "fix the read gap and re-run mc doctor"
	} else {
		f6.Status = StatusOK
		f6.Evidence = "legacy plain merge-checkers check is not required"
	}
	out = append(out, f6)

	// MC-D-014 a ruleset covers more than one branch but requires one branch's
	// per-base check name (or requires another branch's check by mismatch).
	f7 := ReportFinding{ID: ProbeBranchCheckScope, Scope: ScopeRepo, Target: target, Severity: SeverityHigh, Expected: expectedBranchCheckScope}
	violations := []string{}
	for _, rs := range matching {
		contexts := rulesetGateContexts(rs)
		if len(contexts) == 0 {
			continue
		}
		multi := rulesetCoversMultipleBranches(rs)
		for _, c := range contexts {
			if !strings.HasPrefix(c, checkname.Prefix+"/") {
				continue
			}
			if (multi && requiredContext != "" && c == requiredContext) || (requiredContext != "" && c != requiredContext) {
				violations = append(violations, fmt.Sprintf("ruleset %s requires %s for branch %s", rs.Name, c, branch))
			}
		}
	}
	if len(violations) > 0 {
		f7.Status = StatusFinding
		f7.Evidence = strings.Join(uniqueStrings(violations), "; ")
		f7.Fix = "run mc enforce for this repository/branch and apply the generated commands (one ruleset per branch with exact refs and that branch's own check)"
	} else if hasRulesetGap {
		f7.Status = StatusUnknown
		f7.Evidence = rulesetGapEvidence
		f7.Fix = "fix the read gap and re-run mc doctor"
	} else {
		f7.Status = StatusOK
		f7.Evidence = "no ruleset requires another branch's check"
	}
	out = append(out, f7)
	return out
}

func requiredFromRules(rules []gh.Rule, source string) []requiredEntry {
	out := []requiredEntry{}
	for _, r := range rules {
		if r.Type != "required_status_checks" || r.RequiredChecks == nil {
			continue
		}
		for _, c := range r.RequiredChecks.Checks {
			var id *int64
			if c.IntegrationID != nil {
				v := *c.IntegrationID
				id = &v
			}
			out = append(out, requiredEntry{source: source, context: c.Context, integration: id})
		}
	}
	return out
}

func rulesetGateContexts(rs gh.Ruleset) []string {
	out := []string{}
	for _, r := range rs.Rules {
		if r.Type != "required_status_checks" || r.RequiredChecks == nil {
			continue
		}
		for _, c := range r.RequiredChecks.Checks {
			if c.Context == "merge-checkers" || strings.HasPrefix(c.Context, checkname.Prefix+"/") {
				out = append(out, c.Context)
			}
		}
	}
	return out
}

func rulesetCoversMultipleBranches(rs gh.Ruleset) bool {
	if rs.Conditions.RefName == nil {
		return false
	}
	multi := false
	count := 0
	for _, p := range rs.Conditions.RefName.Include {
		if strings.ContainsAny(p, "*?") || p == "~ALL" {
			multi = true
			break
		}
		count++
	}
	return multi || count > 1
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func matchingBranchRulesets(rulesets []gh.Ruleset, repo gh.RepoInfo, branch string) []gh.Ruleset {
	out := []gh.Ruleset{}
	ref := "refs/heads/" + branch
	for _, rs := range rulesets {
		if rs.Enforcement != "active" {
			continue
		}
		if rs.Target != "" && rs.Target != "branch" {
			continue
		}
		if !rulesetAppliesToRef(rs, repo.DefaultBranch, ref) {
			continue
		}
		out = append(out, rs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func collectRules(rulesets []gh.Ruleset) []gh.Rule {
	out := []gh.Rule{}
	for _, rs := range rulesets {
		out = append(out, rs.Rules...)
	}
	return out
}

func rulesetAppliesToRef(rs gh.Ruleset, defaultBranch, ref string) bool {
	if rs.Conditions.RefName == nil {
		return false
	}
	matches := func(pattern string) bool {
		switch pattern {
		case "~DEFAULT_BRANCH":
			return ref == "refs/heads/"+defaultBranch
		case "~ALL":
			return strings.HasPrefix(ref, "refs/heads/")
		}
		return globMatch(pattern, ref)
	}
	included := false
	for _, p := range rs.Conditions.RefName.Include {
		if matches(p) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, p := range rs.Conditions.RefName.Exclude {
		if matches(p) {
			return false
		}
	}
	return true
}

func globMatch(pattern, value string) bool {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	b.WriteString("$")
	ok, err := regexp.MatchString(b.String(), value)
	return err == nil && ok
}

var errRulesetDetailIncomplete = errors.New("ruleset detail is incomplete or uses an unmodelled condition")

func readGapReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, gh.ErrResponseTooLarge) {
		return "response exceeded size limit"
	}
	if errors.Is(err, errRulesetDetailIncomplete) {
		return err.Error()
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
