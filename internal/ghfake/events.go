package ghfake

import "strings"

// Event is an internal fake event emitted when state changes the way a GitHub
// webhook would report it. #13 turns these into HMAC-signed webhooks.
type Event struct {
	Type    string         `json:"type"`             // push, pull_request, check_run, repository_ruleset, ...
	Action  string         `json:"action,omitempty"` // e.g. opened, synchronize, closed, created, completed
	Repo    string         `json:"repo,omitempty"`   // lowercased owner/name
	Payload map[string]any `json:"payload"`
}

func repoEventPayload(repo *Repo) map[string]any {
	if repo == nil {
		return nil
	}
	return map[string]any{
		"id":        repo.ID,
		"name":      repo.Name,
		"full_name": repo.Owner + "/" + repo.Name,
		"private":   repo.Private,
		"owner": map[string]any{
			"login": repo.Owner,
			"type":  "Organization",
		},
		"default_branch": repo.DefaultBranch,
	}
}

// prEventPayload builds a pull_request webhook payload. The sender defaults to
// the PR author (correct for "opened"); callers override it with the acting
// GitHub account for closed, edited and synchronize events.
func (f *Fake) prEventPayload(p *PullRequest, repo *Repo) map[string]any {
	headRepo := repo
	if p.HeadRepo != "" {
		if owner, name, ok := strings.Cut(p.HeadRepo, "/"); ok {
			f.mu.Lock()
			if fork := f.repoByOwnerNameLocked(owner, name); fork != nil {
				c := *fork
				headRepo = &c
			}
			f.mu.Unlock()
		}
	}
	head := map[string]any{
		"label": headRepo.Owner + ":" + p.HeadRef,
		"ref":   p.HeadRef,
		"sha":   p.HeadSHA,
		"repo":  repoEventPayload(headRepo),
	}
	base := map[string]any{
		"label": repo.Owner + ":" + p.BaseRef,
		"ref":   p.BaseRef,
		"sha":   p.BaseSHA,
		"repo":  repoEventPayload(repo),
	}
	user := f.webhookUserPayload(p.User)
	return map[string]any{
		"action": pStateAction(p),
		"number": p.Number,
		"pull_request": map[string]any{
			"id":     p.ID,
			"number": p.Number,
			"state":  p.State,
			"title":  p.Title,
			"body":   p.Body,
			"head":   head,
			"base":   base,
			"user":   user,
			"merged": p.Merged,
		},
		"repository": repoEventPayload(repo),
		"sender":     user,
	}
}

func pStateAction(p *PullRequest) string {
	if p.State == "closed" {
		return "closed"
	}
	return "opened"
}
