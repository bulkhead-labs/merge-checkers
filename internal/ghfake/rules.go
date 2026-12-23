package ghfake

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

func isZeroSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func (g *gitRunner) isAncestor(repoDir string, env []string, ancestor, descendant string) (bool, error) {
	if !isHexSHA(ancestor) || !isHexSHA(descendant) {
		return false, errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, env, "merge-base", "--is-ancestor", ancestor, descendant)
	_ = out
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("merge-base --is-ancestor: %v: %s", err, string(errOut))
}

func refPatternMatches(pattern, ref, defaultBranch string) bool {
	switch pattern {
	case "~DEFAULT_BRANCH":
		return ref == "refs/heads/"+defaultBranch
	case "~ALL":
		return strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/")
	}
	var b strings.Builder
	b.WriteString("^")
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if i+1 < len(runes) && runes[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	b.WriteString("$")
	ok, err := regexp.MatchString(b.String(), ref)
	return err == nil && ok
}

func namePatternMatches(pattern, name string) bool {
	if pattern == "~ALL" {
		return true
	}
	var b strings.Builder
	b.WriteString("^")
	for _, ch := range pattern {
		switch ch {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	ok, err := regexp.MatchString(b.String(), name)
	return err == nil && ok
}

// rulesetMatchesRepo reports whether an organization ruleset targets repo.
func rulesetMatchesRepo(rs *Ruleset, repo *Repo) bool {
	if rs.Org == "" {
		return true
	}
	cond := rs.Conditions.RepositoryName
	if cond == nil {
		return false
	}
	full := repo.Owner + "/" + repo.Name
	match := func(pattern string) bool {
		target := repo.Name
		if strings.Contains(pattern, "/") {
			target = full
		}
		return namePatternMatches(pattern, target)
	}
	included := false
	for _, p := range cond.Include {
		if match(p) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, p := range cond.Exclude {
		if match(p) {
			return false
		}
	}
	return true
}

func rulesetMatchesRef(rs *Ruleset, repo *Repo, ref string) bool {
	if rs.Conditions.RefName == nil {
		return false
	}
	included := false
	for _, p := range rs.Conditions.RefName.Include {
		if refPatternMatches(p, ref, repo.DefaultBranch) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, p := range rs.Conditions.RefName.Exclude {
		if refPatternMatches(p, ref, repo.DefaultBranch) {
			return false
		}
	}
	return true
}

func roleBypassRank(role string) int {
	switch lower(role) {
	case "read":
		return 1
	case "write":
		return 2
	case "maintain":
		return 3
	case "admin":
		return 4
	case "owner":
		return 5
	default:
		return 0
	}
}

func repositoryRoleRank(actorID int64) int {
	switch actorID {
	case 2: // maintain
		return 3
	case 4: // write
		return 2
	case 5: // admin
		return 4
	default:
		return 99
	}
}

func actorBypassesRuleset(rs *Ruleset, actor *pushActor, repoRole, orgRole, path string) bool {
	if actor == nil {
		return false
	}
	for _, ba := range rs.BypassActors {
		if ba.BypassMode == "pull_request" && path != "merge" {
			continue
		}
		if ba.BypassMode != "always" && ba.BypassMode != "pull_request" {
			continue
		}
		switch ba.ActorType {
		case "OrganizationAdmin":
			if actor.Kind == authUser && (orgRole == "owner" || orgRole == "admin") {
				return true
			}
		case "Integration":
			if actor.AppID != 0 && ba.ActorID != nil && *ba.ActorID == actor.AppID {
				return true
			}
		case "RepositoryRole":
			if actor.Kind == authUser && ba.ActorID != nil {
				need := repositoryRoleRank(*ba.ActorID)
				if need <= roleBypassRank(repoRole) {
					return true
				}
			}
		}
	}
	return false
}

// evaluateRules returns the first refusal reason from any active matching
// ruleset that the actor cannot bypass. Any evaluation error refuses.
func (f *Fake) evaluateRules(repo *Repo, actor *pushActor, path string, u RefUpdate, checkSHA, mergeMethod, baseTip string, objectEnv []string) string {
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	var rulesets []*Ruleset
	for _, rs := range f.store.state.Rulesets {
		matches := rs.Repo == rk
		if !matches && rs.Org != "" && lower(rs.Org) == lower(repo.Owner) {
			matches = rulesetMatchesRepo(rs, repo)
		}
		if matches && rs.Enforcement == "active" && rulesetMatchesRef(rs, repo, u.Ref) {
			rulesets = append(rulesets, copyRuleset(rs))
		}
	}
	sort.Slice(rulesets, func(i, j int) bool { return rulesets[i].ID < rulesets[j].ID })
	repoRole := ""
	orgRole := ""
	if actor != nil && actor.Kind == authUser {
		repoRole = actor.RepoRole
		if repoRole == "" {
			repoRole = effectiveRepoRoleLocked(f.store.state, repo, actor.Login)
		}
		orgRole = orgRoleLocked(f.store.state, repo.Owner, actor.Login)
	}
	var runs []CheckRun
	for _, run := range f.store.state.CheckRuns {
		if run.Repo == rk {
			runs = append(runs, *run)
		}
	}
	f.mu.Unlock()
	if len(rulesets) == 0 {
		return ""
	}

	dir := f.store.repoDir(repo.Owner, repo.Name)
	for _, rs := range rulesets {
		if actorBypassesRuleset(rs, actor, repoRole, orgRole, path) {
			continue
		}
		for _, rule := range rs.Rules {
			reason := f.evaluateRule(repo, dir, objectEnv, path, u, rule, checkSHA, mergeMethod, baseTip, runs)
			if reason != "" {
				return reason
			}
		}
	}
	return ""
}

func (f *Fake) evaluateRule(repo *Repo, dir string, objectEnv []string, path string, u RefUpdate, rule RulesetRule, checkSHA, mergeMethod, baseTip string, runs []CheckRun) string {
	newZero := isZeroSHA(u.New)
	oldZero := isZeroSHA(u.Old)
	switch rule.Type {
	case "deletion":
		if newZero {
			if len(u.Ref) >= len("refs/tags/") && u.Ref[:len("refs/tags/")] == "refs/tags/" {
				return ruleReasonDeleteTag
			}
			return ruleReasonDelete
		}
	case "non_fast_forward":
		if newZero || oldZero {
			return ""
		}
		ok, err := f.git.isAncestor(dir, objectEnv, u.Old, u.New)
		if err != nil {
			return ruleReasonEvaluatorErr
		}
		if !ok {
			return ruleReasonNonFastFwd
		}
	case "pull_request":
		if path != "merge" {
			return ruleReasonPullRequest
		}
		method := mergeMethod
		if method == "" {
			method = "merge"
		}
		allowed := false
		if rule.Parameters != nil {
			for _, m := range rule.Parameters.AllowedMergeMethods {
				if m == method {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return ruleReasonMergeMethod(method)
		}
	case "required_status_checks":
		if rule.Parameters == nil {
			return ruleReasonEvaluatorErr
		}
		if newZero {
			return ""
		}
		if rule.Parameters.DoNotEnforceOnCreate != nil && *rule.Parameters.DoNotEnforceOnCreate && oldZero {
			return ""
		}
		commit := u.New
		if checkSHA != "" {
			commit = checkSHA
		}
		strict := rule.Parameters.StrictRequiredStatusChecksPolicy != nil && *rule.Parameters.StrictRequiredStatusChecksPolicy
		if strict && path == "merge" && len(rule.Parameters.RequiredStatusChecks) > 0 {
			if baseTip == "" || isZeroSHA(baseTip) {
				return ruleReasonRequiredCheck(rule.Parameters.RequiredStatusChecks[0].Context)
			}
			ok, err := f.git.isAncestor(dir, nil, baseTip, commit)
			if err != nil || !ok {
				return ruleReasonRequiredCheck(rule.Parameters.RequiredStatusChecks[0].Context)
			}
		}
		for _, required := range rule.Parameters.RequiredStatusChecks {
			var newest *CheckRun
			for i := range runs {
				run := &runs[i]
				if run.HeadSHA != commit || run.Name != required.Context {
					continue
				}
				if required.IntegrationID != nil && run.AppID != *required.IntegrationID {
					continue
				}
				if newest == nil || run.ID > newest.ID {
					newest = run
				}
			}
			if newest == nil || newest.Status != "completed" || newest.Conclusion == nil {
				return ruleReasonRequiredCheck(required.Context)
			}
			switch *newest.Conclusion {
			case "success", "neutral", "skipped":
			default:
				return ruleReasonRequiredCheck(required.Context)
			}
		}
	default:
		return ruleReasonEvaluatorErr
	}
	return ""
}
