// Package settings holds the non-secret deployment settings roles read from
// the environment. Secrets never live here: they stay in SOPS files or the
// database. The MC_* names follow the design's deployment-settings-in-env
// rule so compose and `mc dev` pass a role the same shape of configuration.
package settings

import (
	"errors"
	"net/url"
	"os"
	"sort"
	"strings"
)

// Environment variable names for the non-secret deployment settings.
const (
	EnvDatabaseURL     = "MC_DATABASE_URL"
	EnvListenAddr      = "MC_LISTEN_ADDR"
	EnvGitHubAPIURL    = "MC_GITHUB_API_URL"
	EnvGitHubWebURL    = "MC_GITHUB_WEB_URL"
	EnvSignerURL       = "MC_SIGNER_URL"
	EnvSecretsDir      = "MC_SECRETS_DIR"
	EnvAgeIdentityFile = "MC_AGE_IDENTITY_FILE"
	EnvGitHubAppID     = "MC_GITHUB_APP_ID"
	EnvMDS3Metadata    = "MC_MDS3_METADATA"
)

// Settings is the non-secret deployment configuration for one role. Every
// field is a path, URL or listen address; no secret value is carried here.
type Settings struct {
	DatabaseURL     string // MC_DATABASE_URL: Postgres DSN
	ListenAddr      string // MC_LISTEN_ADDR: loopback listener address
	GitHubAPIURL    string // MC_GITHUB_API_URL: GitHub-compatible API base URL
	GitHubWebURL    string // MC_GITHUB_WEB_URL: GitHub web base URL for OAuth
	SignerURL       string // MC_SIGNER_URL: internal signer service URL
	SecretsDir      string // MC_SECRETS_DIR: directory holding the role's SOPS file
	AgeIdentityFile string // MC_AGE_IDENTITY_FILE: path to the age identity used to decrypt it
	GitHubAppID     string // MC_GITHUB_APP_ID: GitHub App id for the signer's JWTs
	MDS3Metadata    string // MC_MDS3_METADATA: operator-bundled offline FIDO MDS3 BLOB path
}

// ValidateGitHubWebURL validates a GitHub web base URL for OAuth. It must be
// an absolute http(s) URL with a host and no userinfo, query, fragment or
// non-root path. Plain http is allowed only for localhost or loopback hosts.
func ValidateGitHubWebURL(raw string) error {
	if raw == "" {
		return errors.New("GitHub web URL is required")
	}
	if strings.TrimSpace(raw) != raw {
		return errors.New("GitHub web URL has surrounding whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("GitHub web URL is invalid")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("GitHub web URL must use http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("GitHub web URL has no host")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("GitHub web URL must not contain userinfo, query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("GitHub web URL must not have a path")
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return errors.New("GitHub web URL may use http only for localhost or loopback")
		}
	}
	return nil
}

// Load reads settings through lookup. A nil lookup reads the process
// environment. Missing variables are returned empty; callers decide which are
// required for their role.
func Load(lookup func(string) string) Settings {
	if lookup == nil {
		lookup = os.Getenv
	}
	return Settings{
		DatabaseURL:     lookup(EnvDatabaseURL),
		ListenAddr:      lookup(EnvListenAddr),
		GitHubAPIURL:    lookup(EnvGitHubAPIURL),
		GitHubWebURL:    lookup(EnvGitHubWebURL),
		SignerURL:       lookup(EnvSignerURL),
		SecretsDir:      lookup(EnvSecretsDir),
		AgeIdentityFile: lookup(EnvAgeIdentityFile),
		GitHubAppID:     lookup(EnvGitHubAppID),
		MDS3Metadata:    lookup(EnvMDS3Metadata),
	}
}

// Environ renders the non-empty settings as KEY=VALUE entries suitable for a
// child process environment, sorted by name.
func (s Settings) Environ() []string {
	entries := []string{
		EnvDatabaseURL + "=" + s.DatabaseURL,
		EnvListenAddr + "=" + s.ListenAddr,
		EnvGitHubAPIURL + "=" + s.GitHubAPIURL,
		EnvGitHubWebURL + "=" + s.GitHubWebURL,
		EnvSignerURL + "=" + s.SignerURL,
		EnvSecretsDir + "=" + s.SecretsDir,
		EnvAgeIdentityFile + "=" + s.AgeIdentityFile,
		EnvGitHubAppID + "=" + s.GitHubAppID,
		EnvMDS3Metadata + "=" + s.MDS3Metadata,
	}
	values := map[string]string{
		EnvDatabaseURL:     s.DatabaseURL,
		EnvListenAddr:      s.ListenAddr,
		EnvGitHubAPIURL:    s.GitHubAPIURL,
		EnvGitHubWebURL:    s.GitHubWebURL,
		EnvSignerURL:       s.SignerURL,
		EnvSecretsDir:      s.SecretsDir,
		EnvAgeIdentityFile: s.AgeIdentityFile,
		EnvGitHubAppID:     s.GitHubAppID,
		EnvMDS3Metadata:    s.MDS3Metadata,
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		name, _, _ := strings.Cut(entry, "=")
		if values[name] != "" {
			out = append(out, entry)
		}
	}
	sort.Strings(out)
	return out
}
