package demo

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GitPusher pushes commits to ghfake over real git smart HTTP. Work dirs live
// under workRoot so stack cleanup removes them; the git child environment is
// an allowlist like the e2e git fixture.
type GitPusher struct {
	gitURL   string
	token    string
	user     string
	workRoot string
	secrets  *SecretSet
}

// NewGitPusher returns a pusher for gitURL and the user token, committing as
// the demo's default user alice.
func NewGitPusher(gitURL, token, workRoot string, secrets *SecretSet) *GitPusher {
	return NewGitPusherAs(gitURL, token, User, workRoot, secrets)
}

// NewGitPusherAs returns a pusher for gitURL and the user token, committing as
// user.
func NewGitPusherAs(gitURL, token, user, workRoot string, secrets *SecretSet) *GitPusher {
	return &GitPusher{gitURL: gitURL, token: token, user: user, workRoot: workRoot, secrets: secrets}
}

// Push creates or updates branch with files and returns the pushed commit
// sha.
func (g *GitPusher) Push(ctx context.Context, owner, repo, branch string, files map[string]string, message string) (string, error) {
	if g.gitURL == "" || g.token == "" || g.workRoot == "" {
		return "", fmt.Errorf("git pusher is not configured")
	}
	user := g.user
	if user == "" {
		user = User
	}
	if err := os.MkdirAll(g.workRoot, 0o700); err != nil {
		return "", fmt.Errorf("create git work root: %w", err)
	}
	pushDir, err := os.MkdirTemp(g.workRoot, "push-")
	if err != nil {
		return "", fmt.Errorf("create git work dir: %w", err)
	}
	work := filepath.Join(pushDir, "work")
	home := filepath.Join(pushDir, "home")
	if err := os.MkdirAll(work, 0o755); err != nil {
		return "", fmt.Errorf("create git work dir: %w", err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", fmt.Errorf("create git home dir: %w", err)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+g.token))
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=" + home,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: " + auth,
		"PATH=" + os.Getenv("PATH"),
	}
	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = work
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		text := string(out)
		if err != nil {
			var secrets []string
			if g.secrets != nil {
				secrets = g.secrets.Values()
			}
			text = Scrub(text, secrets)
			return text, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(text))
		}
		return text, nil
	}

	if _, err := run("init", "-q", "-b", "main"); err != nil {
		return "", err
	}
	if _, err := run("config", "user.name", user); err != nil {
		return "", err
	}
	if _, err := run("config", "user.email", user+"@ghfake.local"); err != nil {
		return "", err
	}
	remote := strings.TrimRight(g.gitURL, "/") + "/" + owner + "/" + repo + ".git"
	if _, err := run("remote", "add", "origin", remote); err != nil {
		return "", err
	}
	lsOut, err := run("ls-remote", "--heads", "origin")
	if err != nil {
		return "", err
	}
	hasBranch, hasMain, hasAny := false, false, false
	firstBranch := ""
	for _, line := range strings.Split(strings.TrimSpace(lsOut), "\n") {
		if line == "" {
			continue
		}
		hasAny = true
		if idx := strings.Index(line, "\trefs/heads/"); idx >= 0 {
			name := strings.TrimPrefix(line[idx:], "\trefs/heads/")
			if firstBranch == "" {
				firstBranch = name
			}
			if name == branch {
				hasBranch = true
			}
			if name == "main" {
				hasMain = true
			}
		}
	}
	switch {
	case hasBranch:
		if _, err := run("fetch", "-q", "origin", branch); err != nil {
			return "", err
		}
		if _, err := run("reset", "--hard", "-q", "FETCH_HEAD"); err != nil {
			return "", err
		}
	case hasAny:
		base := "main"
		if !hasMain {
			base = firstBranch
		}
		if _, err := run("fetch", "-q", "origin", base); err != nil {
			return "", err
		}
		if _, err := run("reset", "--hard", "-q", "FETCH_HEAD"); err != nil {
			return "", err
		}
	}
	for rel, content := range files {
		full := filepath.Join(work, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", fmt.Errorf("create %s: %w", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			return "", fmt.Errorf("write %s: %w", rel, err)
		}
	}
	if _, err := run("add", "-A"); err != nil {
		return "", err
	}
	if _, err := run("commit", "-q", "-m", message); err != nil {
		return "", err
	}
	shaOut, err := run("rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(shaOut)
	if _, err := run("push", "-q", "origin", "HEAD:refs/heads/"+branch); err != nil {
		return "", err
	}
	return sha, nil
}
