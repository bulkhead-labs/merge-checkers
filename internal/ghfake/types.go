package ghfake

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// GitHub-shaped response builders. The structs and maps here are ghfake's own
// types written against the pinned OpenAPI slice; go-github's structs are not
// used for encoding because their omitempty tags drop required null fields.

func escPath(segments ...string) string {
	parts := make([]string, len(segments))
	for i, s := range segments {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

func simpleUserMap(login string, id int64, typ string) map[string]any {
	if typ == "" {
		typ = "User"
	}
	return map[string]any{
		"login":               login,
		"id":                  id,
		"node_id":             nodeID("U", id),
		"avatar_url":          "",
		"gravatar_id":         nil,
		"url":                 "",
		"html_url":            "",
		"followers_url":       "",
		"following_url":       "",
		"gists_url":           "",
		"starred_url":         "",
		"subscriptions_url":   "",
		"organizations_url":   "",
		"repos_url":           "",
		"events_url":          "",
		"received_events_url": "",
		"type":                typ,
		"site_admin":          false,
		"name":                nil,
		"email":               nil,
	}
}

func simpleUserWithBase(base, login string, id int64, typ string) map[string]any {
	m := simpleUserMap(login, id, typ)
	u := base + "/users/" + escPath(login)
	m["url"] = base + "/api/v3/users/" + escPath(login)
	m["html_url"] = base + "/" + escPath(login)
	m["avatar_url"] = base + "/avatars/" + escPath(login)
	m["followers_url"] = u + "/followers"
	m["following_url"] = u + "/following{/other_user}"
	m["gists_url"] = u + "/gists{/gist_id}"
	m["starred_url"] = u + "/starred{/owner}{/repo}"
	m["subscriptions_url"] = u + "/subscriptions"
	m["organizations_url"] = u + "/orgs"
	m["repos_url"] = u + "/repos"
	m["events_url"] = u + "/events{/privacy}"
	m["received_events_url"] = u + "/received_events"
	return m
}

func privateUserMap(base string, u *User) map[string]any {
	m := simpleUserWithBase(base, u.Login, u.ID, "User")
	m["created_at"] = formatTime(u.CreatedAt)
	m["updated_at"] = formatTime(u.UpdatedAt)
	m["bio"] = nil
	m["blog"] = nil
	m["company"] = nil
	m["email"] = nil
	m["hireable"] = nil
	m["location"] = nil
	m["twitter_username"] = nil
	m["collaborators"] = 0
	m["disk_usage"] = 0
	m["followers"] = 0
	m["following"] = 0
	m["owned_private_repos"] = 0
	m["private_gists"] = 0
	m["public_gists"] = 0
	m["public_repos"] = 0
	m["total_private_repos"] = 0
	m["two_factor_authentication"] = false
	m["notification_email"] = nil
	m["user_view_type"] = "default"
	if u.Name != "" {
		m["name"] = u.Name
	} else {
		m["name"] = nil
	}
	return m
}

func (f *Fake) userMap(base, login string) map[string]any {
	f.mu.Lock()
	u := f.userLocked(login)
	var id int64
	var typ = "User"
	if u != nil {
		id = u.ID
		typ = "User"
	}
	f.mu.Unlock()
	if u == nil {
		id = 1
	}
	m := simpleUserWithBase(base, login, id, typ)
	return m
}

func (f *Fake) repoJSON(repo *Repo, variant, base string) map[string]any {
	owner := repo.Owner
	name := repo.Name
	apiRepo := base + "/api/v3/repos/" + escPath(owner, name)
	htmlRepo := base + "/" + escPath(owner, name)
	clone := htmlRepo + ".git"
	var desc any
	if repo.Description != "" {
		desc = repo.Description
	} else {
		desc = nil
	}
	ownerLogin := owner
	ownerID := int64(1)
	ownerType := "Organization"
	f.mu.Lock()
	if o := f.orgLocked(owner); o != nil {
		ownerID = o.ID
		ownerType = "Organization"
	} else if u := f.userLocked(owner); u != nil {
		ownerID = u.ID
		ownerType = "User"
	}
	f.mu.Unlock()
	m := map[string]any{
		"id":                           repo.ID,
		"node_id":                      nodeID("R", repo.ID),
		"name":                         name,
		"full_name":                    owner + "/" + name,
		"owner":                        simpleUserWithBase(base, ownerLogin, ownerID, ownerType),
		"private":                      repo.Private,
		"html_url":                     htmlRepo,
		"description":                  desc,
		"fork":                         false,
		"url":                          apiRepo,
		"archive_url":                  apiRepo + "/{archive_format}{/ref}",
		"assignees_url":                apiRepo + "/assignees{/user}",
		"blobs_url":                    apiRepo + "/git/blobs{/sha}",
		"branches_url":                 apiRepo + "/branches{/branch}",
		"collaborators_url":            apiRepo + "/collaborators{/collaborator}",
		"comments_url":                 apiRepo + "/comments{/number}",
		"commits_url":                  apiRepo + "/commits{/sha}",
		"compare_url":                  apiRepo + "/compare/{base}...{head}",
		"contents_url":                 apiRepo + "/contents/{+path}",
		"contributors_url":             apiRepo + "/contributors",
		"deployments_url":              apiRepo + "/deployments",
		"downloads_url":                apiRepo + "/downloads",
		"events_url":                   apiRepo + "/events",
		"forks_url":                    apiRepo + "/forks",
		"git_commits_url":              apiRepo + "/git/commits{/sha}",
		"git_refs_url":                 apiRepo + "/git/refs{/sha}",
		"git_tags_url":                 apiRepo + "/git/tags{/sha}",
		"hooks_url":                    apiRepo + "/hooks",
		"issue_comment_url":            apiRepo + "/issues/comments{/number}",
		"issue_events_url":             apiRepo + "/issues/events{/number}",
		"issues_url":                   apiRepo + "/issues{/number}",
		"keys_url":                     apiRepo + "/keys{/key_id}",
		"labels_url":                   apiRepo + "/labels{/name}",
		"languages_url":                apiRepo + "/languages",
		"merges_url":                   apiRepo + "/merges",
		"milestones_url":               apiRepo + "/milestones{/number}",
		"notifications_url":            apiRepo + "/notifications{?since,all,participating}",
		"pulls_url":                    apiRepo + "/pulls{/number}",
		"releases_url":                 apiRepo + "/releases{/id}",
		"stargazers_url":               apiRepo + "/stargazers",
		"statuses_url":                 apiRepo + "/statuses/{sha}",
		"subscribers_url":              apiRepo + "/subscribers",
		"subscription_url":             apiRepo + "/subscription",
		"tags_url":                     apiRepo + "/tags",
		"teams_url":                    apiRepo + "/teams",
		"trees_url":                    apiRepo + "/git/trees{/sha}",
		"clone_url":                    clone,
		"git_url":                      clone,
		"ssh_url":                      "git@" + "ghfake.local:" + owner + "/" + name + ".git",
		"svn_url":                      htmlRepo,
		"default_branch":               repo.DefaultBranch,
		"visibility":                   visibility(repo.Private),
		"created_at":                   formatTime(repo.CreatedAt),
		"updated_at":                   formatTime(repo.UpdatedAt),
		"pushed_at":                    formatTime(pushedAt(repo)),
		"archived":                     false,
		"disabled":                     false,
		"open_issues":                  0,
		"open_issues_count":            0,
		"forks":                        0,
		"forks_count":                  0,
		"stargazers_count":             0,
		"watchers":                     0,
		"watchers_count":               0,
		"size":                         0,
		"language":                     nil,
		"license":                      nil,
		"homepage":                     nil,
		"mirror_url":                   nil,
		"has_issues":                   true,
		"has_projects":                 true,
		"has_wiki":                     true,
		"has_pages":                    false,
		"has_discussions":              false,
		"has_downloads":                true,
		"has_pull_requests":            true,
		"allow_forking":                true,
		"is_template":                  false,
		"delete_branch_on_merge":       false,
		"pull_request_creation_policy": "all",
		"web_commit_signoff_required":  false,
		"topics":                       []string{},
		"permissions": map[string]any{
			"admin":    false,
			"maintain": false,
			"pull":     true,
			"push":     true,
			"triage":   false,
		},
	}
	if variant == "full" {
		m["network_count"] = 0
		m["subscribers_count"] = 0
	}
	return m
}

func visibility(private bool) string {
	if private {
		return "private"
	}
	return "public"
}

func pushedAt(repo *Repo) time.Time {
	if repo.PushedAt != nil {
		return *repo.PushedAt
	}
	if !repo.UpdatedAt.IsZero() {
		return repo.UpdatedAt
	}
	return repo.CreatedAt
}

func diffEntryMap(df *DiffFile, owner, name, ref, base string) map[string]any {
	filename := df.Filename
	apiRepo := base + "/api/v3/repos/" + escPath(owner, name)
	htmlRepo := base + "/" + escPath(owner, name)
	m := map[string]any{
		"filename":     filename,
		"additions":    df.Additions,
		"deletions":    df.Deletions,
		"changes":      df.Changes,
		"status":       df.Status,
		"sha":          df.SHA,
		"blob_url":     htmlRepo + "/blob/" + ref + "/" + escPath(filename),
		"raw_url":      htmlRepo + "/raw/" + ref + "/" + escPath(filename),
		"contents_url": apiRepo + "/contents/" + escPath(filename) + "?ref=" + url.QueryEscape(ref),
	}
	if df.PreviousFilename != "" {
		m["previous_filename"] = df.PreviousFilename
	}
	if df.Patch != "" {
		m["patch"] = df.Patch
	}
	return m
}

func (f *Fake) commitJSON(repo *Repo, info *gitCommitInfo, base string) map[string]any {
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	htmlRepo := base + "/" + escPath(repo.Owner, repo.Name)
	f.mu.Lock()
	authorUser := f.userLocked(info.AuthorName)
	committerUser := f.userLocked(info.CommitterName)
	f.mu.Unlock()
	authorTop := map[string]any{}
	if authorUser != nil {
		authorTop = simpleUserWithBase(base, authorUser.Login, authorUser.ID, "User")
	}
	committerTop := map[string]any{}
	if committerUser != nil {
		committerTop = simpleUserWithBase(base, committerUser.Login, committerUser.ID, "User")
	}
	gitAuthor := map[string]any{
		"name":  info.AuthorName,
		"email": info.AuthorEmail,
		"date":  info.AuthorDate,
	}
	gitCommitter := map[string]any{
		"name":  info.CommitterName,
		"email": info.CommitterEmail,
		"date":  info.CommitterDate,
	}
	parents := make([]any, 0, len(info.Parents))
	for _, p := range info.Parents {
		parents = append(parents, map[string]any{
			"sha": p,
			"url": apiRepo + "/commits/" + p,
		})
	}
	return map[string]any{
		"sha":          info.SHA,
		"node_id":      nodeID("C", 0),
		"url":          apiRepo + "/commits/" + info.SHA,
		"html_url":     htmlRepo + "/commit/" + info.SHA,
		"comments_url": apiRepo + "/commits/" + info.SHA + "/comments",
		"commit": map[string]any{
			"author":        gitAuthor,
			"committer":     gitCommitter,
			"message":       info.Message,
			"tree":          map[string]any{"sha": info.TreeSHA, "url": apiRepo + "/git/trees/" + info.TreeSHA},
			"url":           apiRepo + "/git/commits/" + info.SHA,
			"comment_count": 0,
		},
		"author":    authorTop,
		"committer": committerTop,
		"parents":   parents,
	}
}

func diffEntriesJSON(files []*DiffFile, owner, name, ref, base string) []any {
	out := make([]any, 0, len(files))
	for _, df := range files {
		out = append(out, diffEntryMap(df, owner, name, ref, base))
	}
	return out
}

func (f *Fake) prJSON(p *PullRequest, repo *Repo, base string, simple bool) map[string]any {
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	htmlRepo := base + "/" + escPath(repo.Owner, repo.Name)
	prAPI := apiRepo + "/pulls/" + fmt.Sprintf("%d", p.Number)
	prHTML := htmlRepo + "/pull/" + fmt.Sprintf("%d", p.Number)
	user := f.userMap(base, p.User)
	headOwner := repo.Owner
	headRepoSource := repo
	if p.HeadRepo != "" {
		if owner, name, ok := strings.Cut(p.HeadRepo, "/"); ok {
			f.mu.Lock()
			fork := f.repoByOwnerNameLocked(owner, name)
			if fork != nil {
				c := *fork
				headRepoSource = &c
				headOwner = c.Owner
			}
			f.mu.Unlock()
		}
	}
	headRepo := f.repoJSON(headRepoSource, "repository", base)
	baseRepo := f.repoJSON(repo, "repository", base)
	head := map[string]any{
		"label": headOwner + ":" + p.HeadRef,
		"ref":   p.HeadRef,
		"sha":   p.HeadSHA,
		"user":  user,
		"repo":  headRepo,
	}
	baseBranch := map[string]any{
		"label": repo.Owner + ":" + p.BaseRef,
		"ref":   p.BaseRef,
		"sha":   p.BaseSHA,
		"user":  user,
		"repo":  baseRepo,
	}
	link := func(href string) map[string]any { return map[string]any{"href": href} }
	links := map[string]any{
		"self":            link(prAPI),
		"html":            link(prHTML),
		"issue":           link(apiRepo + "/issues/" + fmt.Sprintf("%d", p.Number)),
		"comments":        link(apiRepo + "/issues/" + fmt.Sprintf("%d", p.Number) + "/comments"),
		"review_comments": link(prAPI + "/comments"),
		"review_comment":  link(apiRepo + "/pulls/comments{/number}"),
		"commits":         link(prAPI + "/commits"),
		"statuses":        link(apiRepo + "/statuses/" + p.HeadSHA),
	}
	body := any(nil)
	if p.Body != nil {
		body = *p.Body
	}
	// Counts and diff sizes are best-effort; the diff itself is computed from
	// the repository when available.
	additions, deletions, changedFiles, commitCount := 0, 0, 0, 0
	repoDir := f.store.repoDir(repo.Owner, repo.Name)
	baseSHA := p.BaseSHA
	if cur, err := f.git.resolveBranch(repoDir, p.BaseRef); err == nil && cur != "" {
		baseSHA = cur
	}
	if mergeBase, err := f.git.mergeBase(repoDir, baseSHA, p.HeadSHA); err == nil {
		if files, err := f.git.diffEntries(repoDir, mergeBase, p.HeadSHA); err == nil {
			changedFiles = len(files)
			for _, df := range files {
				additions += df.Additions
				deletions += df.Deletions
			}
		}
		if commits, err := f.git.revListRange(repoDir, mergeBase, p.HeadSHA); err == nil {
			commitCount = len(commits)
		}
	}
	association := "NONE"
	f.mu.Lock()
	if f.orgLocked(repo.Owner) != nil {
		if orgRoleLocked(f.store.state, repo.Owner, p.User) != "" {
			association = "MEMBER"
		}
		if strings.EqualFold(p.User, repo.Owner) {
			association = "OWNER"
		}
	}
	f.mu.Unlock()
	m := map[string]any{
		"id":                  p.ID,
		"node_id":             nodeID("PR", p.ID),
		"number":              p.Number,
		"state":               p.State,
		"locked":              false,
		"title":               p.Title,
		"user":                user,
		"body":                body,
		"created_at":          formatTime(p.CreatedAt),
		"updated_at":          formatTime(p.UpdatedAt),
		"closed_at":           formatTimePtr(p.ClosedAt),
		"merged_at":           formatTimePtr(p.MergedAt),
		"merge_commit_sha":    mergeCommitSHA(p),
		"assignee":            nil,
		"assignees":           []any{},
		"requested_reviewers": []any{},
		"requested_teams":     []any{},
		"labels":              []any{},
		"milestone":           nil,
		"draft":               p.Draft,
		"commits_url":         prAPI + "/commits",
		"review_comments_url": prAPI + "/comments",
		"review_comment_url":  apiRepo + "/pulls/comments{/number}",
		"comments_url":        apiRepo + "/issues/" + fmt.Sprintf("%d", p.Number) + "/comments",
		"statuses_url":        apiRepo + "/statuses/" + p.HeadSHA,
		"head":                head,
		"base":                baseBranch,
		"_links":              links,
		"author_association":  association,
		"auto_merge":          nil,
		"url":                 prAPI,
		"html_url":            prHTML,
		"diff_url":            prHTML + ".diff",
		"patch_url":           prHTML + ".patch",
		"issue_url":           apiRepo + "/issues/" + fmt.Sprintf("%d", p.Number),
	}
	if !simple {
		m["additions"] = additions
		m["deletions"] = deletions
		m["changed_files"] = changedFiles
		m["commits"] = commitCount
		m["comments"] = 0
		m["review_comments"] = 0
		m["maintainer_can_modify"] = false
		m["mergeable"] = true
		m["mergeable_state"] = "clean"
		m["merged"] = p.Merged
		if p.MergedBy != "" {
			m["merged_by"] = f.userMap(base, p.MergedBy)
		} else {
			m["merged_by"] = nil
		}
	}
	return m
}

func mergeCommitSHA(p *PullRequest) any {
	if p.MergeCommitSHA != "" {
		return p.MergeCommitSHA
	}
	return nil
}

func (f *Fake) integrationJSON(app *App, base string) map[string]any {
	events := app.Events
	if len(events) == 0 {
		events = []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"}
	}
	perms := copyPermissions(app.Permissions)
	return map[string]any{
		"id":                  app.ID,
		"slug":                app.Slug,
		"node_id":             nodeID("A", app.ID),
		"owner":               simpleUserWithBase(base, "ghfake", 1, "User"),
		"name":                app.Name,
		"description":         nil,
		"external_url":        "",
		"html_url":            base + "/apps/" + escPath(app.Slug),
		"created_at":          formatTime(app.CreatedAt),
		"updated_at":          formatTime(app.UpdatedAt),
		"permissions":         perms,
		"events":              events,
		"client_id":           app.ClientID,
		"installations_count": 0,
	}
}

func (f *Fake) installationJSON(inst *Installation, app *App, base string) map[string]any {
	accountID := int64(1)
	f.mu.Lock()
	if o := f.orgLocked(inst.Account); o != nil {
		accountID = o.ID
	} else if u := f.userLocked(inst.Account); u != nil {
		accountID = u.ID
	}
	f.mu.Unlock()
	account := simpleUserWithBase(base, inst.Account, accountID, inst.AccountType)
	events := []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"}
	if app != nil && len(app.Events) > 0 {
		events = append([]string(nil), app.Events...)
	}
	slug := ""
	appID := inst.AppID
	if app != nil {
		slug = app.Slug
		appID = app.ID
	}
	return map[string]any{
		"id":                   inst.ID,
		"app_id":               appID,
		"app_slug":             slug,
		"client_id":            "",
		"target_id":            accountID,
		"target_type":          inst.AccountType,
		"account":              account,
		"access_tokens_url":    base + "/api/v3/app/installations/" + fmt.Sprintf("%d", inst.ID) + "/access_tokens",
		"repositories_url":     base + "/api/v3/installation/repositories",
		"html_url":             base + "/settings/installations/" + fmt.Sprintf("%d", inst.ID),
		"single_file_name":     nil,
		"repository_selection": inst.RepositorySelection,
		"events":               events,
		"permissions":          copyPermissions(inst.Permissions),
		"created_at":           formatTime(inst.CreatedAt),
		"updated_at":           formatTime(inst.UpdatedAt),
		"suspended_by":         nil,
		"suspended_at":         formatTimePtr(inst.SuspendedAt),
	}
}

func installationTokenJSON(token string, rec *TokenRecord, repos []*Repo, base string, f *Fake) map[string]any {
	repoList := make([]any, 0, len(repos))
	for _, r := range repos {
		repoList = append(repoList, f.repoJSON(r, "repository", base))
	}
	return map[string]any{
		"token":                token,
		"expires_at":           formatTime(rec.ExpiresAt),
		"permissions":          copyPermissions(rec.Permissions),
		"repositories":         repoList,
		"repository_selection": selectionFor(rec),
	}
}

func selectionFor(rec *TokenRecord) string {
	if rec.AllRepos {
		return "all"
	}
	return "selected"
}

func organizationJSON(o *Org, base string, includePlan bool) map[string]any {
	api := base + "/api/v3/orgs/" + escPath(o.Login)
	html := base + "/" + escPath(o.Login)
	plan := o.Plan
	if plan == "" {
		plan = "team"
	}
	out := map[string]any{
		"login":                     o.Login,
		"id":                        o.ID,
		"node_id":                   nodeID("O", o.ID),
		"url":                       api,
		"repos_url":                 api + "/repos",
		"events_url":                api + "/events",
		"hooks_url":                 api + "/hooks",
		"issues_url":                api + "/issues",
		"members_url":               api + "/members{/member}",
		"public_members_url":        api + "/public_members{/member}",
		"avatar_url":                base + "/avatars/" + escPath(o.Login),
		"description":               nil,
		"name":                      o.Name,
		"company":                   nil,
		"blog":                      nil,
		"location":                  nil,
		"email":                     nil,
		"twitter_username":          nil,
		"is_verified":               false,
		"has_organization_projects": false,
		"has_repository_projects":   false,
		"public_repos":              0,
		"public_gists":              0,
		"followers":                 0,
		"following":                 0,
		"html_url":                  html,
		"created_at":                formatTime(o.CreatedAt),
		"updated_at":                formatTime(o.UpdatedAt),
		"type":                      "Organization",
		"archived_at":               nil,
	}
	if includePlan {
		out["plan"] = map[string]any{
			"name":          plan,
			"space":         0,
			"private_repos": 0,
			"filled_seats":  0,
			"seats":         0,
		}
	}
	return out
}

func (f *Fake) checkRunJSON(run *CheckRun, repo *Repo, base string) map[string]any {
	var app *App
	f.mu.Lock()
	if a := f.store.state.Apps[run.AppID]; a != nil {
		c := *a
		c.Permissions = copyPermissions(a.Permissions)
		app = &c
	}
	// Matching open pull requests for this head SHA.
	var prs []*PullRequest
	for _, p := range f.store.state.PullRequests {
		if p.Repo == repoKey(repo.Owner, repo.Name) && p.HeadSHA == run.HeadSHA && p.State == "open" {
			c := *p
			prs = append(prs, &c)
		}
	}
	f.mu.Unlock()
	sort.Slice(prs, func(i, j int) bool { return prs[i].Number < prs[j].Number })
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	htmlRepo := base + "/" + escPath(repo.Owner, repo.Name)
	runURL := apiRepo + "/check-runs/" + fmt.Sprintf("%d", run.ID)
	prMaps := make([]any, 0, len(prs))
	for _, p := range prs {
		repoMin := map[string]any{
			"id":   repo.ID,
			"name": repo.Name,
			"url":  apiRepo,
		}
		prMaps = append(prMaps, map[string]any{
			"id":     p.ID,
			"number": p.Number,
			"url":    apiRepo + "/pulls/" + fmt.Sprintf("%d", p.Number),
			"head": map[string]any{
				"ref":  p.HeadRef,
				"sha":  p.HeadSHA,
				"repo": repoMin,
			},
			"base": map[string]any{
				"ref":  p.BaseRef,
				"sha":  p.BaseSHA,
				"repo": repoMin,
			},
		})
	}
	var title, summary, text any
	title, summary, text = nil, nil, nil
	if run.Output != nil {
		if run.Output.Title != nil {
			title = *run.Output.Title
		}
		if run.Output.Summary != nil {
			summary = *run.Output.Summary
		}
		if run.Output.Text != nil {
			text = *run.Output.Text
		}
	}
	var appVal any
	if app != nil {
		appVal = f.integrationJSON(app, base)
	}
	return map[string]any{
		"id":           run.ID,
		"node_id":      nodeID("CR", run.ID),
		"head_sha":     run.HeadSHA,
		"name":         run.Name,
		"url":          runURL,
		"html_url":     htmlRepo + "/runs/" + fmt.Sprintf("%d", run.ID),
		"details_url":  strOrNil(run.DetailsURL),
		"status":       run.Status,
		"conclusion":   strOrNil(run.Conclusion),
		"started_at":   formatTimePtr(run.StartedAt),
		"completed_at": formatTimePtr(run.CompletedAt),
		"external_id":  strOrNil(run.ExternalID),
		"check_suite":  map[string]any{"id": run.CheckSuiteID},
		"output": map[string]any{
			"title":             title,
			"summary":           summary,
			"text":              text,
			"annotations_count": 0,
			"annotations_url":   runURL + "/annotations",
		},
		"app":           appVal,
		"pull_requests": prMaps,
	}
}

func strOrNil(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}
