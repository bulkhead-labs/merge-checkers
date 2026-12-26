package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	gogithub "github.com/google/go-github/v93/github"
)

const (
	maxReadPages = 100
	readPerPage  = 100
)

// StatusOf returns the GitHub HTTP status carried by err, or 0.
func StatusOf(err error) int {
	if err == nil {
		return 0
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status
	}
	var re *RateLimitError
	if errors.As(err, &re) {
		return re.Status
	}
	var ge *gogithub.ErrorResponse
	if errors.As(err, &ge) && ge.Response != nil {
		return ge.Response.StatusCode
	}
	return 0
}

// IsNotFound reports whether err is a GitHub 404.
func IsNotFound(err error) bool { return StatusOf(err) == http.StatusNotFound }

// IsForbidden reports whether err is a GitHub 403 refusal (not a redirect).
func IsForbidden(err error) bool { return StatusOf(err) == http.StatusForbidden }

// IsUnauthorized reports whether err is a GitHub 401.
func IsUnauthorized(err error) bool { return StatusOf(err) == http.StatusUnauthorized }

// OrgPlan is the plan part of an organization response.
type OrgPlan struct {
	Name         string
	Space        int
	PrivateRepos int
	FilledSeats  int
	Seats        int
}

// OrgInfo is the organization read model doctor uses.
type OrgInfo struct {
	ID    int64
	Login string
	Plan  *OrgPlan
}

// RepoInfo is the repository read model doctor uses.
type RepoInfo struct {
	ID            int64
	Owner         string
	Name          string
	FullName      string
	Private       bool
	DefaultBranch string
}

// RequiredStatusCheck is one required status check entry.
type RequiredStatusCheck struct {
	Context       string
	IntegrationID *int64
}

// RequiredStatusChecksParams is the required_status_checks rule payload.
type RequiredStatusChecksParams struct {
	Checks               []RequiredStatusCheck
	Strict               bool
	DoNotEnforceOnCreate *bool
}

// Rule is one effective or ruleset rule. Only fields doctor and enforce need
// are typed; Raw keeps the full rule JSON (parameters included) so an existing
// ruleset can be rewritten without dropping unrelated rules.
type Rule struct {
	Type           string
	RequiredChecks *RequiredStatusChecksParams
	Raw            json.RawMessage
}

// RefNameCondition is a ruleset ref_name condition.
type RefNameCondition struct {
	Include []string
	Exclude []string
}

// RepositoryNameCondition is an org ruleset repository_name condition.
type RepositoryNameCondition struct {
	Include   []string
	Exclude   []string
	Protected *bool
}

// RulesetConditions are the conditions of a repo or org ruleset.
type RulesetConditions struct {
	RefName        *RefNameCondition
	RepositoryName *RepositoryNameCondition
}

// BypassActor is one ruleset bypass actor.
type BypassActor struct {
	ActorID    *int64
	ActorType  string
	BypassMode string
}

// Ruleset is one repository or organization ruleset. GitHub's list endpoints
// return summaries without conditions, rules or bypass_actors; callers that
// need the full object must fetch GET .../rulesets/{id}. ConditionsAbsent and
// RulesAbsent record that the response omitted those fields, so a summary is
// never mistaken for a ruleset with empty conditions or rules.
type Ruleset struct {
	ID                   int64
	Name                 string
	Target               string
	SourceType           string
	Source               string
	Enforcement          string
	BypassActors         *[]BypassActor // nil when GitHub omitted bypass_actors (read gap)
	Conditions           RulesetConditions
	Rules                []Rule
	ConditionsAbsent     bool
	RulesAbsent          bool
	UnmodelledConditions []string // condition keys this model does not understand (e.g. repository_id)
	ReadGap              string   // safe caller-supplied detail read failure reason
}

// FullyRead reports whether the response carried modelled conditions and rules.
func (r Ruleset) FullyRead() bool {
	return !r.ConditionsAbsent && !r.RulesAbsent && len(r.UnmodelledConditions) == 0
}

// BranchProtection is the subset of legacy branch protection doctor reads.
type BranchProtection struct {
	Name                     string
	RequiredStatusChecks     *RequiredStatusChecksParams
	RequiredChecksPresent    bool
	EnforceAdmins            *bool
	RequiredPRReviewsPresent bool
	BypassAllowanceUsers     int
	BypassAllowanceTeams     int
	BypassAllowanceApps      int
	AllowForcePushes         *bool
	AllowDeletions           *bool
}

type rawPlan struct {
	Name         string `json:"name"`
	Space        int    `json:"space"`
	PrivateRepos int    `json:"private_repos"`
	FilledSeats  int    `json:"filled_seats"`
	Seats        int    `json:"seats"`
}

// AppInfo is the authenticated App's non-secret identity.
type AppInfo struct {
	ID          int64
	Slug        string
	Name        string
	Permissions map[string]string
	Events      []string
}

func decodeOrgPlan(raw *rawPlan) (*OrgPlan, error) {
	if raw == nil {
		return nil, nil
	}
	name := strings.ToLower(strings.TrimSpace(raw.Name))
	if name == "" {
		return nil, errors.New("github: organization plan has no name")
	}
	return &OrgPlan{Name: name, Space: raw.Space, PrivateRepos: raw.PrivateRepos, FilledSeats: raw.FilledSeats, Seats: raw.Seats}, nil
}

// GetOrg reads GET /orgs/{org}. Plan is present only when GitHub returns it to
// this token; a read-only installation token may not see it. Use AdminClient's
// GetOrgPlan for the one-time admin-token path.
func (c *InstallationClient) GetOrg(ctx context.Context, org string) (OrgInfo, error) {
	if org == "" {
		return OrgInfo{}, errors.New("github: org is required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return OrgInfo{}, errors.New("github: nil installation client")
	}
	return c.client.getOrgWithToken(ctx, c.token, org)
}

func (a *AdminClient) getOrg(ctx context.Context, org string) (OrgInfo, error) {
	if a == nil || a.client == nil || len(a.token) == 0 {
		return OrgInfo{}, errors.New("github: nil admin client")
	}
	return a.client.getOrgWithToken(ctx, a.token, org)
}

func (c *Client) getOrgWithToken(ctx context.Context, token []byte, org string) (OrgInfo, error) {
	path := fmt.Sprintf("orgs/%s", queryEscape(org))
	resp, err := c.doTokenRequest(ctx, token, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return OrgInfo{}, err
	}
	var raw struct {
		ID    int64    `json:"id"`
		Login string   `json:"login"`
		Plan  *rawPlan `json:"plan"`
	}
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return OrgInfo{}, fmt.Errorf("github: decode org: %w", err)
	}
	if raw.Login == "" {
		return OrgInfo{}, errors.New("github: org response has no login")
	}
	plan, err := decodeOrgPlan(raw.Plan)
	if err != nil {
		return OrgInfo{}, err
	}
	return OrgInfo{ID: raw.ID, Login: raw.Login, Plan: plan}, nil
}

// AdminClient GetOrgPlan reads the organization plan through the explicit
// admin-token path only (mc init's one-time admin token).
func (a *AdminClient) GetOrgPlan(ctx context.Context, org string) (OrgPlan, error) {
	info, err := a.getOrg(ctx, org)
	if err != nil {
		return OrgPlan{}, err
	}
	if info.Plan == nil {
		return OrgPlan{}, errors.New("github: organization plan is not visible to this token")
	}
	return *info.Plan, nil
}

// ListOrgRepos reads GET /orgs/{org}/repos with the one-time admin token and
// returns sorted owner/name values for the organization. Only the onboarding
// inventory uses this admin path.
func (a *AdminClient) ListOrgRepos(ctx context.Context, org string) ([]string, Rate, error) {
	if a == nil || a.client == nil || len(a.token) == 0 {
		return nil, Rate{}, errors.New("github: nil admin client")
	}
	if org == "" {
		return nil, Rate{}, errors.New("github: org is required")
	}
	path := fmt.Sprintf("orgs/%s/repos", queryEscape(org))
	return a.client.listOrgRepos(ctx, a.token, org, path)
}

// ListOrgRepos reads GET /orgs/{org}/repos with the installation token; an
// installation token only sees repositories accessible to the installation.
func (c *InstallationClient) ListOrgRepos(ctx context.Context, org string) ([]string, Rate, error) {
	if org == "" {
		return nil, Rate{}, errors.New("github: org is required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return nil, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("orgs/%s/repos", queryEscape(org))
	return c.client.listOrgRepos(ctx, c.token, org, path)
}

func (c *Client) listOrgRepos(ctx context.Context, token []byte, org, path string) ([]string, Rate, error) {
	raws, rate, err := paginate(ctx, c, token, path, nil, func(raw json.RawMessage) (string, error) {
		var r struct {
			Name     string `json:"name"`
			FullName string `json:"full_name"`
			Owner    struct {
				Login string `json:"login"`
			} `json:"owner"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return "", fmt.Errorf("github: decode repo: %w", err)
		}
		if r.Name == "" {
			return "", errors.New("github: repo response has no name")
		}
		full := r.FullName
		if full == "" {
			owner := r.Owner.Login
			if owner == "" {
				owner = org
			}
			full = owner + "/" + r.Name
		}
		owner, name, ok := strings.Cut(full, "/")
		if !ok || owner == "" || name == "" || name != r.Name || !strings.EqualFold(owner, org) {
			return "", errors.New("github: repo response is outside the organization")
		}
		return full, nil
	})
	if err != nil {
		return nil, rate, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raws))
	for _, full := range raws {
		key := strings.ToLower(full)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, full)
	}
	sort.Strings(out)
	return out, rate, nil
}

// ListOrgRulesets reads GET /orgs/{org}/rulesets with the one-time admin
// token. It is the org ruleset inventory for mc init's hint.
func (a *AdminClient) ListOrgRulesets(ctx context.Context, org string) ([]Ruleset, Rate, error) {
	if a == nil || a.client == nil || len(a.token) == 0 {
		return nil, Rate{}, errors.New("github: nil admin client")
	}
	if org == "" {
		return nil, Rate{}, errors.New("github: org is required")
	}
	path := fmt.Sprintf("orgs/%s/rulesets", queryEscape(org))
	return paginate(ctx, a.client, a.token, path, nil, decodeRuleset)
}

// GetRepo reads GET /repos/{owner}/{repo}.
func (c *InstallationClient) GetRepo(ctx context.Context, owner, repo string) (RepoInfo, error) {
	if owner == "" || repo == "" {
		return RepoInfo{}, errors.New("github: owner and repo are required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return RepoInfo{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("repos/%s/%s", queryEscape(owner), queryEscape(repo))
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return RepoInfo{}, err
	}
	var raw struct {
		ID            int64  `json:"id"`
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		Private       *bool  `json:"private"`
		DefaultBranch string `json:"default_branch"`
		Owner         struct {
			Login string `json:"login"`
		} `json:"owner"`
	}
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return RepoInfo{}, fmt.Errorf("github: decode repo: %w", err)
	}
	if raw.Name == "" || raw.DefaultBranch == "" || raw.Private == nil {
		return RepoInfo{}, errors.New("github: repo response is incomplete")
	}
	ownerLogin := raw.Owner.Login
	if ownerLogin == "" {
		ownerLogin = owner
	}
	fullName := raw.FullName
	if fullName == "" {
		fullName = ownerLogin + "/" + raw.Name
	}
	return RepoInfo{
		ID:            raw.ID,
		Owner:         ownerLogin,
		Name:          raw.Name,
		FullName:      fullName,
		Private:       *raw.Private,
		DefaultBranch: raw.DefaultBranch,
	}, nil
}

type rawRule struct {
	Type       string          `json:"type"`
	Parameters json.RawMessage `json:"parameters"`
}

func decodeRules(raw []json.RawMessage) ([]Rule, error) {
	out := make([]Rule, 0, len(raw))
	for _, item := range raw {
		var rr rawRule
		if err := json.Unmarshal(item, &rr); err != nil {
			return nil, fmt.Errorf("github: decode rule: %w", err)
		}
		if rr.Type == "" {
			return nil, errors.New("github: rule has no type")
		}
		rule := Rule{Type: rr.Type, Raw: append(json.RawMessage(nil), item...)}
		if rr.Type == "required_status_checks" && len(rr.Parameters) > 0 && string(rr.Parameters) != "null" {
			checks, err := decodeRequiredStatusChecks(rr.Parameters)
			if err != nil {
				return nil, err
			}
			rule.RequiredChecks = checks
		}
		out = append(out, rule)
	}
	return out, nil
}

func decodeRequiredStatusChecks(raw json.RawMessage) (*RequiredStatusChecksParams, error) {
	var p struct {
		Checks []struct {
			Context       string `json:"context"`
			IntegrationID *int64 `json:"integration_id"`
		} `json:"required_status_checks"`
		Strict               *bool `json:"strict_required_status_checks_policy"`
		DoNotEnforceOnCreate *bool `json:"do_not_enforce_on_create"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("github: decode required_status_checks: %w", err)
	}
	strict := false
	if p.Strict != nil {
		strict = *p.Strict
	}
	params := &RequiredStatusChecksParams{Strict: strict, DoNotEnforceOnCreate: p.DoNotEnforceOnCreate}
	for _, c := range p.Checks {
		if c.Context == "" {
			return nil, errors.New("github: required status check has no context")
		}
		params.Checks = append(params.Checks, RequiredStatusCheck{Context: c.Context, IntegrationID: c.IntegrationID})
	}
	return params, nil
}

func decodeRuleset(raw json.RawMessage) (Ruleset, error) {
	var r struct {
		ID           int64           `json:"id"`
		Name         string          `json:"name"`
		Target       string          `json:"target"`
		SourceType   string          `json:"source_type"`
		Source       string          `json:"source"`
		Enforcement  string          `json:"enforcement"`
		BypassActors json.RawMessage `json:"bypass_actors"`
		Conditions   json.RawMessage `json:"conditions"`
		Rules        json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Ruleset{}, fmt.Errorf("github: decode ruleset: %w", err)
	}
	if r.ID <= 0 || r.Name == "" || r.Enforcement == "" {
		return Ruleset{}, errors.New("github: ruleset response is incomplete")
	}
	rs := Ruleset{
		ID: r.ID, Name: r.Name, Target: r.Target, SourceType: r.SourceType,
		Source: r.Source, Enforcement: r.Enforcement,
	}
	if len(r.BypassActors) > 0 && string(r.BypassActors) != "null" {
		var actors []struct {
			ActorID    *int64 `json:"actor_id"`
			ActorType  string `json:"actor_type"`
			BypassMode string `json:"bypass_mode"`
		}
		if err := json.Unmarshal(r.BypassActors, &actors); err != nil {
			return Ruleset{}, fmt.Errorf("github: decode bypass_actors: %w", err)
		}
		list := make([]BypassActor, 0, len(actors))
		for _, a := range actors {
			if a.ActorType == "" {
				return Ruleset{}, errors.New("github: bypass actor has no type")
			}
			list = append(list, BypassActor{ActorID: a.ActorID, ActorType: a.ActorType, BypassMode: a.BypassMode})
		}
		rs.BypassActors = &list
	}
	if len(r.Conditions) == 0 || string(r.Conditions) == "null" {
		rs.ConditionsAbsent = true
	} else {
		var cond map[string]json.RawMessage
		if err := json.Unmarshal(r.Conditions, &cond); err != nil {
			return Ruleset{}, fmt.Errorf("github: decode conditions: %w", err)
		}
		keys := make([]string, 0, len(cond))
		for k := range cond {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := cond[k]
			switch k {
			case "ref_name":
				if len(val) == 0 || string(val) == "null" {
					continue
				}
				var ref struct {
					Include []string `json:"include"`
					Exclude []string `json:"exclude"`
				}
				if err := json.Unmarshal(val, &ref); err != nil {
					return Ruleset{}, fmt.Errorf("github: decode ref_name: %w", err)
				}
				rs.Conditions.RefName = &RefNameCondition{
					Include: append([]string(nil), ref.Include...),
					Exclude: append([]string(nil), ref.Exclude...),
				}
			case "repository_name":
				if len(val) == 0 || string(val) == "null" {
					continue
				}
				var rn struct {
					Include   []string `json:"include"`
					Exclude   []string `json:"exclude"`
					Protected *bool    `json:"protected"`
				}
				if err := json.Unmarshal(val, &rn); err != nil {
					return Ruleset{}, fmt.Errorf("github: decode repository_name: %w", err)
				}
				rs.Conditions.RepositoryName = &RepositoryNameCondition{
					Include:   append([]string(nil), rn.Include...),
					Exclude:   append([]string(nil), rn.Exclude...),
					Protected: rn.Protected,
				}
			default:
				rs.UnmodelledConditions = append(rs.UnmodelledConditions, k)
			}
		}
	}
	if len(r.Rules) == 0 || string(r.Rules) == "null" {
		rs.RulesAbsent = true
	} else {
		var rawRules []json.RawMessage
		if err := json.Unmarshal(r.Rules, &rawRules); err != nil {
			return Ruleset{}, fmt.Errorf("github: decode rules: %w", err)
		}
		rules, err := decodeRules(rawRules)
		if err != nil {
			return Ruleset{}, err
		}
		rs.Rules = rules
	}
	return rs, nil
}

// paginate reads all array pages from path, following Link rel=next only when
// it stays on the configured base URL, with a visited-URL loop guard and a
// hard page bound. Each page is decoded into elements by decode.
func paginate[T any](ctx context.Context, c *Client, token []byte, path string, query map[string]string, decode func(json.RawMessage) (T, error)) ([]T, Rate, error) {
	if c == nil || len(token) == 0 {
		return nil, Rate{}, errors.New("github: token is required")
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, Rate{}, fmt.Errorf("github: bad base URL")
	}
	q := map[string]string{}
	for k, v := range query {
		q[k] = v
	}
	q["per_page"] = strconv.Itoa(readPerPage)
	initial := c.baseURL + strings.TrimPrefix(path, "/")
	if len(q) > 0 {
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, urlQueryEscape(k)+"="+urlQueryEscape(q[k]))
		}
		initial += "?" + strings.Join(parts, "&")
	}
	current := initial
	visited := map[string]bool{}
	var out []T
	var lastRate Rate
	for page := 0; page < maxReadPages; page++ {
		if visited[current] {
			return nil, lastRate, errors.New("github: pagination loop detected")
		}
		visited[current] = true
		resp, err := c.doRawURL(ctx, token, http.MethodGet, current, nil, "")
		if err != nil {
			return nil, respRate(resp), err
		}
		lastRate = resp.Rate
		var raws []json.RawMessage
		if err := json.Unmarshal(resp.Body, &raws); err != nil {
			return nil, lastRate, fmt.Errorf("github: decode page: %w", err)
		}
		for _, raw := range raws {
			v, err := decode(raw)
			if err != nil {
				return nil, lastRate, err
			}
			out = append(out, v)
		}
		next, ok := nextLinkURL(resp.Header.Get("Link"))
		if !ok {
			return out, lastRate, nil
		}
		resolved, err := resolveNextOnBase(base, current, next)
		if err != nil {
			return nil, lastRate, err
		}
		current = resolved
	}
	return nil, lastRate, fmt.Errorf("github: pagination exceeded %d pages", maxReadPages)
}

// resolveNextOnBase resolves a Link rel=next URL against the current request
// and refuses anything that leaves the configured API scheme, host or base
// path (no userinfo or fragment).
func resolveNextOnBase(base *url.URL, current, next string) (string, error) {
	curURL, err := url.Parse(current)
	if err != nil {
		return "", errors.New("github: pagination next link leaves the configured API base")
	}
	parsedNext, err := url.Parse(next)
	if err != nil {
		return "", errors.New("github: pagination next link leaves the configured API base")
	}
	resolved := curURL.ResolveReference(parsedNext)
	if resolved.Scheme != base.Scheme || resolved.Host != base.Host || resolved.User != nil || resolved.Fragment != "" ||
		!strings.HasPrefix(resolved.EscapedPath(), base.EscapedPath()) {
		return "", errors.New("github: pagination next link leaves the configured API base")
	}
	return resolved.String(), nil
}

// ListRepoRulesets reads GET /repos/{owner}/{repo}/rulesets. With
// includesParents true it asks GitHub to include rulesets configured at higher
// levels that apply to the repository.
func (c *InstallationClient) ListRepoRulesets(ctx context.Context, owner, repo string, includesParents bool) ([]Ruleset, Rate, error) {
	if owner == "" || repo == "" {
		return nil, Rate{}, errors.New("github: owner and repo are required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return nil, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("repos/%s/%s/rulesets", queryEscape(owner), queryEscape(repo))
	var q map[string]string
	if includesParents {
		q = map[string]string{"includes_parents": "true"}
	}
	return paginate(ctx, c.client, c.token, path, q, decodeRuleset)
}

// ListOrgRulesets reads GET /orgs/{org}/rulesets.
func (c *InstallationClient) ListOrgRulesets(ctx context.Context, org string) ([]Ruleset, Rate, error) {
	if org == "" {
		return nil, Rate{}, errors.New("github: org is required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return nil, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("orgs/%s/rulesets", queryEscape(org))
	return paginate(ctx, c.client, c.token, path, nil, decodeRuleset)
}

// GetRepoRuleset reads GET /repos/{owner}/{repo}/rulesets/{ruleset_id}: the
// full ruleset including conditions, rules and bypass_actors.
func (c *InstallationClient) GetRepoRuleset(ctx context.Context, owner, repo string, id int64, includesParents bool) (Ruleset, Rate, error) {
	if owner == "" || repo == "" {
		return Ruleset{}, Rate{}, errors.New("github: owner and repo are required")
	}
	if id <= 0 {
		return Ruleset{}, Rate{}, errors.New("github: positive ruleset id is required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return Ruleset{}, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("repos/%s/%s/rulesets/%d", queryEscape(owner), queryEscape(repo), id)
	var q map[string]string
	if includesParents {
		q = map[string]string{"includes_parents": "true"}
	}
	resp, err := c.request(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return Ruleset{}, respRate(resp), err
	}
	rs, err := decodeRuleset(resp.Body)
	if err != nil {
		return Ruleset{}, resp.Rate, err
	}
	return rs, resp.Rate, nil
}

// GetOrgRuleset reads GET /orgs/{org}/rulesets/{ruleset_id}: the full ruleset
// including conditions and rules (bypass_actors are present only when readable).
func (c *InstallationClient) GetOrgRuleset(ctx context.Context, org string, id int64) (Ruleset, Rate, error) {
	if org == "" {
		return Ruleset{}, Rate{}, errors.New("github: org is required")
	}
	if id <= 0 {
		return Ruleset{}, Rate{}, errors.New("github: positive ruleset id is required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return Ruleset{}, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("orgs/%s/rulesets/%d", queryEscape(org), id)
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return Ruleset{}, respRate(resp), err
	}
	rs, err := decodeRuleset(resp.Body)
	if err != nil {
		return Ruleset{}, resp.Rate, err
	}
	return rs, resp.Rate, nil
}

func decodeRule(raw json.RawMessage) (Rule, error) {
	rules, err := decodeRules([]json.RawMessage{raw})
	if err != nil {
		return Rule{}, err
	}
	return rules[0], nil
}

// GetBranchRules reads GET /repos/{owner}/{repo}/rules/branches/{branch}:
// all active rules that apply to the branch. The branch need not exist.
func (c *InstallationClient) GetBranchRules(ctx context.Context, owner, repo, branch string) ([]Rule, Rate, error) {
	if owner == "" || repo == "" || branch == "" {
		return nil, Rate{}, errors.New("github: owner, repo and branch are required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return nil, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("repos/%s/%s/rules/branches/%s", queryEscape(owner), queryEscape(repo), url.PathEscape(branch))
	return paginate(ctx, c.client, c.token, path, nil, decodeRule)
}

// GetBranchProtection reads GET /repos/{owner}/{repo}/branches/{branch}/protection.
// A 404 is returned as a StatusError with status 404 (the branch has no legacy
// branch protection).
func (c *InstallationClient) GetBranchProtection(ctx context.Context, owner, repo, branch string) (BranchProtection, Rate, error) {
	if owner == "" || repo == "" || branch == "" {
		return BranchProtection{}, Rate{}, errors.New("github: owner, repo and branch are required")
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return BranchProtection{}, Rate{}, errors.New("github: nil installation client")
	}
	path := fmt.Sprintf("repos/%s/%s/branches/%s/protection", queryEscape(owner), queryEscape(repo), url.PathEscape(branch))
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return BranchProtection{}, respRate(resp), err
	}
	var raw struct {
		Name                 string `json:"name"`
		RequiredStatusChecks *struct {
			Strict   *bool    `json:"strict"`
			Contexts []string `json:"contexts"`
			Checks   []struct {
				Context string `json:"context"`
				AppID   *int64 `json:"app_id"`
			} `json:"checks"`
		} `json:"required_status_checks"`
		EnforceAdmins *struct {
			Enabled *bool `json:"enabled"`
		} `json:"enforce_admins"`
		RequiredPullRequestReviews *struct {
			BypassPullRequestAllowances *struct {
				Users []json.RawMessage `json:"users"`
				Teams []json.RawMessage `json:"teams"`
				Apps  []json.RawMessage `json:"apps"`
			} `json:"bypass_pull_request_allowances"`
		} `json:"required_pull_request_reviews"`
		AllowForcePushes *struct {
			Enabled *bool `json:"enabled"`
		} `json:"allow_force_pushes"`
		AllowDeletions *struct {
			Enabled *bool `json:"enabled"`
		} `json:"allow_deletions"`
	}
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return BranchProtection{}, resp.Rate, fmt.Errorf("github: decode branch protection: %w", err)
	}
	bp := BranchProtection{Name: raw.Name}
	if raw.RequiredStatusChecks != nil {
		bp.RequiredChecksPresent = true
		strict := false
		if raw.RequiredStatusChecks.Strict != nil {
			strict = *raw.RequiredStatusChecks.Strict
		}
		checks := &RequiredStatusChecksParams{Strict: strict}
		seen := map[string]bool{}
		for _, c := range raw.RequiredStatusChecks.Checks {
			if c.Context == "" {
				return BranchProtection{}, resp.Rate, errors.New("github: branch protection required check has no context")
			}
			checks.Checks = append(checks.Checks, RequiredStatusCheck{Context: c.Context, IntegrationID: c.AppID})
			seen[c.Context] = true
		}
		for _, ctxName := range raw.RequiredStatusChecks.Contexts {
			if ctxName == "" || seen[ctxName] {
				continue
			}
			checks.Checks = append(checks.Checks, RequiredStatusCheck{Context: ctxName})
		}
		bp.RequiredStatusChecks = checks
	}
	if raw.EnforceAdmins != nil && raw.EnforceAdmins.Enabled != nil {
		v := *raw.EnforceAdmins.Enabled
		bp.EnforceAdmins = &v
	}
	if raw.RequiredPullRequestReviews != nil {
		bp.RequiredPRReviewsPresent = true
		if a := raw.RequiredPullRequestReviews.BypassPullRequestAllowances; a != nil {
			bp.BypassAllowanceUsers = len(a.Users)
			bp.BypassAllowanceTeams = len(a.Teams)
			bp.BypassAllowanceApps = len(a.Apps)
		}
	}
	if raw.AllowForcePushes != nil && raw.AllowForcePushes.Enabled != nil {
		v := *raw.AllowForcePushes.Enabled
		bp.AllowForcePushes = &v
	}
	if raw.AllowDeletions != nil && raw.AllowDeletions.Enabled != nil {
		v := *raw.AllowDeletions.Enabled
		bp.AllowDeletions = &v
	}
	return bp, resp.Rate, nil
}
