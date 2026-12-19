package ghfake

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

func senderPayload(login string) map[string]any {
	if login == "" {
		return nil
	}
	return map[string]any{"login": login}
}

func prEventPayload(p *PullRequest, repo *Repo) map[string]any {
	head := map[string]any{"ref": p.HeadRef, "sha": p.HeadSHA}
	base := map[string]any{"ref": p.BaseRef, "sha": p.BaseSHA}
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
			"user":   map[string]any{"login": p.User},
			"merged": p.Merged,
		},
		"repository": repoEventPayload(repo),
		"sender":     senderPayload(p.User),
	}
}

func pStateAction(p *PullRequest) string {
	if p.State == "closed" {
		return "closed"
	}
	return "opened"
}
