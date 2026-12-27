package devstack

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

func envHas(env []string, want string) bool {
	for _, entry := range env {
		if entry == want {
			return true
		}
	}
	return false
}

func TestS_259_8_RoleEnvAppID(t *testing.T) {
	s := settings.Settings{GitHubAppID: "12345", DatabaseURL: "postgres://local"}
	serve := roleEnv(nil, "serve", s)
	if !envHas(serve, settings.EnvGitHubAppID+"=12345") {
		t.Errorf("serve env missing MC_GITHUB_APP_ID: %v", serve)
	}
	worker := roleEnv(nil, "worker", s)
	if envHas(worker, settings.EnvGitHubAppID+"=12345") {
		t.Errorf("worker env must not carry MC_GITHUB_APP_ID: %v", worker)
	}
	signer := roleEnv(nil, "signer", s)
	if !envHas(signer, settings.EnvGitHubAppID+"=12345") {
		t.Errorf("signer env missing MC_GITHUB_APP_ID: %v", signer)
	}
}

func TestS_259_8_FullStackServeGetsAppIDWorkerDoesNot(t *testing.T) {
	p := startSupervisorConfig(t, helperConfig{
		Root:      tempWorktreeRoot(t),
		Name:      "s259-appid",
		Roles:     []string{"serve", "worker", "signer"},
		Provision: "fake",
	})
	if p.stack.AppID != "1" {
		t.Fatalf("stack.json app_id = %q, want 1", p.stack.AppID)
	}
	records := readRunPidRecords(t, p.stack.StackDir)
	for _, tc := range []struct {
		role string
		want bool
	}{
		{"serve", true},
		{"worker", false},
		{"signer", true},
	} {
		rec, ok := records[tc.role]
		if !ok {
			t.Fatalf("missing run/%s.pid", tc.role)
		}
		data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(rec.PID), "environ"))
		if err != nil {
			t.Fatalf("read %s environ: %v", tc.role, err)
		}
		text := strings.ReplaceAll(string(data), "\x00", "\n")
		has := strings.Contains(text, settings.EnvGitHubAppID+"=1\n")
		if has != tc.want {
			t.Errorf("%s has MC_GITHUB_APP_ID = %v, want %v", tc.role, has, tc.want)
		}
	}
}
