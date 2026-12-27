package signer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// MintRequest asks for one purpose-scoped installation token for one repo.
type MintRequest struct {
	Repo    string `json:"repo"`
	Purpose string `json:"purpose"`
}

// MintResponse is the minted token response. The token is never logged or
// stored by the signer.
type MintResponse struct {
	Token       string            `json:"token"`
	ExpiresAt   string            `json:"expires_at"`
	Permissions map[string]string `json:"permissions"`
	Repository  string            `json:"repository"`
}

var mintReadTable = map[string]map[string]string{
	"ingest": {
		"contents":      "read",
		"pull_requests": "read",
		"members":       "read",
	},
	"doctor": {
		"contents":                    "read",
		"pull_requests":               "read",
		"members":                     "read",
		"administration":              "read",
		"organization_administration": "read",
		"organization_rulesets":       "read",
	},
}

var repoSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

func parseRepo(full string) (owner, name string, err error) {
	if strings.Count(full, "/") != 1 {
		return "", "", errors.New("repo must be owner/name")
	}
	owner, name, _ = strings.Cut(full, "/")
	if !repoSegmentPattern.MatchString(owner) || !repoSegmentPattern.MatchString(name) ||
		owner == "." || owner == ".." || name == "." || name == ".." {
		return "", "", errors.New("repo must be owner/name")
	}
	return owner, name, nil
}

// MintReadToken returns an installation token for req.Repo cut down to the
// fixed read permissions for req.Purpose. Any other purpose, malformed repo or
// GitHub response with broader permissions fails closed.
func (s *Service) MintReadToken(ctx context.Context, req MintRequest) (MintResponse, *APIError) {
	perms, ok := mintReadTable[req.Purpose]
	if !ok {
		return MintResponse{}, newAPIError(400, "invalid_request", "unknown purpose")
	}
	owner, name, err := parseRepo(req.Repo)
	if err != nil {
		return MintResponse{}, newAPIError(400, "invalid_request", err.Error())
	}
	inst, err := s.app.RepoInstallation(ctx, owner, name)
	if err != nil {
		return MintResponse{}, mapMintGitHubError("repo installation", err)
	}
	tok, err := s.app.CreateInstallationToken(ctx, inst.GetID(), clonePermissions(perms), []string{name})
	if err != nil {
		return MintResponse{}, mapMintGitHubError("create installation token", err)
	}
	returned, err := verifyToken(tok, perms, name, false)
	if err != nil {
		return MintResponse{}, newAPIError(502, "github_error", err.Error())
	}
	expires := tok.GetExpiresAt()
	if expires.Time.IsZero() {
		return MintResponse{}, newAPIError(502, "github_error", "installation token response has no expiry")
	}
	return MintResponse{
		Token:       tok.GetToken(),
		ExpiresAt:   expires.UTC().Format(time.RFC3339),
		Permissions: returned,
		Repository:  req.Repo,
	}, nil
}

func clonePermissions(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// verifyToken checks the returned permission map and repository scope against
// the request. Only metadata:read may be added. With allowChecksWrite false no
// checks permission and no write anywhere are accepted.
func verifyToken(tok *gh.InstallationToken, requested map[string]string, repoName string, allowChecksWrite bool) (map[string]string, error) {
	if tok == nil || tok.GetToken() == "" {
		return nil, errors.New("installation token response has no token")
	}
	returned := tok.GetPermissions()
	if len(returned) == 0 {
		return nil, errors.New("installation token response has no permissions")
	}
	for key, raw := range returned {
		level := strings.ToLower(raw)
		if key == "metadata" {
			if level != "read" {
				return nil, fmt.Errorf("token permission %s=%s is broader than allowed", key, raw)
			}
			continue
		}
		if key == "checks" && !allowChecksWrite {
			return nil, errors.New("token unexpectedly has checks permission")
		}
		want, ok := requested[key]
		if !ok {
			return nil, fmt.Errorf("token permission %s is not requested", key)
		}
		if level != want {
			return nil, fmt.Errorf("token permission %s=%s is broader than requested %s", key, raw, want)
		}
		if level != "read" && !(allowChecksWrite && key == "checks" && level == "write") {
			return nil, fmt.Errorf("token permission %s=%s is not allowed", key, raw)
		}
	}
	for key, want := range requested {
		got, ok := returned[key]
		if !ok {
			return nil, fmt.Errorf("token is missing requested permission %s", key)
		}
		if strings.ToLower(got) != want {
			return nil, fmt.Errorf("token permission %s=%s does not match requested %s", key, got, want)
		}
	}
	repos := tok.GetRepositories()
	if len(repos) != 1 {
		return nil, fmt.Errorf("token covers %d repositories, want 1", len(repos))
	}
	if repos[0].GetName() != repoName && repos[0].GetFullName() != repoName {
		return nil, errors.New("token covers a different repository")
	}
	// Return a sorted copy for stable JSON.
	out := make(map[string]string, len(returned))
	keys := make([]string, 0, len(returned))
	for k := range returned {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = returned[k]
	}
	return out, nil
}

func mapGitHubError(op string, err error) *APIError {
	if status, ok := gitHubErrorStatus(err); ok && status == 404 {
		return newAPIError(404, "not_found", op+": not found")
	}
	return newAPIError(502, "github_error", op+" failed")
}

// gitHubErrorStatus extracts the HTTP status from go-github error responses,
// including redirect, rate-limit and abuse responses.
func gitHubErrorStatus(err error) (int, bool) {
	var ge *gogithub.ErrorResponse
	if errors.As(err, &ge) && ge.Response != nil {
		return ge.Response.StatusCode, true
	}
	var rl *gogithub.RateLimitError
	if errors.As(err, &rl) && rl.Response != nil {
		return rl.Response.StatusCode, true
	}
	var al *gogithub.AbuseRateLimitError
	if errors.As(err, &al) && al.Response != nil {
		return al.Response.StatusCode, true
	}
	return 0, false
}

// mapMintGitHubError classifies mint failures. Transport errors, timeouts,
// 5xx and 429 mean GitHub didn't answer (github_unavailable); a 404 means the
// App installation or repo is missing; everything else (including a suspended
// or unapproved App) stays github_error so doctor reports a finding.
func mapMintGitHubError(op string, err error) *APIError {
	status, ok := gitHubErrorStatus(err)
	switch {
	case ok && status == 404:
		return newAPIError(404, "not_found", op+": not found")
	case ok && (status >= 500 || status == 429):
		return newAPIError(502, "github_unavailable", op+" failed")
	case !ok:
		// No HTTP response: only transport errors and timeouts mean GitHub
		// didn't answer; a malformed or overbroad response stays github_error.
		if isTransportError(err) {
			return newAPIError(502, "github_unavailable", op+" failed")
		}
		return newAPIError(502, "github_error", op+" failed")
	default:
		return newAPIError(502, "github_error", op+" failed")
	}
}

func isTransportError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}
