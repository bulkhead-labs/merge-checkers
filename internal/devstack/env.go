package devstack

import (
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

// allowedParentEnv lists the only supervisor environment variables children
// inherit. Everything else in the parent (tokens, model keys, SOPS settings)
// stays out.
var allowedParentEnv = []string{
	"PATH",
	"HOME",
	"TMPDIR",
	"LANG",
	"XDG_RUNTIME_DIR",
	"XDG_CACHE_HOME",
}

// baseEnv returns the allowlisted subset of parent, sorted.
func baseEnv(parent []string) []string {
	values := map[string]string{}
	for _, entry := range parent {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		for _, allowed := range allowedParentEnv {
			if name == allowed {
				values[name] = value
			}
		}
	}
	out := make([]string, 0, len(values))
	for name, value := range values {
		out = append(out, name+"="+value)
	}
	sort.Strings(out)
	return out
}

// roleEnv builds one role's complete environment: the parent allowlist plus
// the MC_* settings relevant to that role. No secret value is ever included.
func roleEnv(parent []string, role string, s settings.Settings) []string {
	env := baseEnv(parent)
	roleSettings := settings.Settings{}
	switch role {
	case "serve":
		roleSettings.DatabaseURL = s.DatabaseURL
		roleSettings.ListenAddr = s.ListenAddr
		roleSettings.GitHubAPIURL = s.GitHubAPIURL
		roleSettings.GitHubWebURL = s.GitHubWebURL
		roleSettings.GitHubAppID = s.GitHubAppID
		roleSettings.SignerURL = s.SignerURL
		roleSettings.SecretsDir = s.SecretsDir
		roleSettings.AgeIdentityFile = s.AgeIdentityFile
		roleSettings.MDS3Metadata = s.MDS3Metadata
	case "worker":
		roleSettings.DatabaseURL = s.DatabaseURL
		roleSettings.SecretsDir = s.SecretsDir
		roleSettings.AgeIdentityFile = s.AgeIdentityFile
	case "signer":
		roleSettings = s
	}
	env = append(env, roleSettings.Environ()...)
	sort.Strings(env)
	return env
}
