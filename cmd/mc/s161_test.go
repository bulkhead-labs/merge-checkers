package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

func TestS_161_InitKeyslotPreflightBeforeManifest(t *testing.T) {
	cases := []struct {
		name string
		args func(t *testing.T, e *s130Env) []string
		want string
	}{
		{
			name: "missing_age_keyslot_file",
			args: func(t *testing.T, e *s130Env) []string {
				return e.args("--signer-keyslot", "age:"+filepath.Join(t.TempDir(), "missing.agekey"))
			},
			want: "signer keyslots",
		},
		{
			name: "missing_plugin_keyslot_file",
			args: func(t *testing.T, e *s130Env) []string {
				pluginPaths := sopsagetest.FakePluginPaths(t, "yubikey")
				oldPlugins := secretsPluginPaths
				t.Cleanup(func() { secretsPluginPaths = oldPlugins })
				secretsPluginPaths = func() map[string]string { return pluginPaths }
				return e.args("--signer-keyslot", "yubikey:"+filepath.Join(t.TempDir(), "missing.identity"))
			},
			want: "signer keyslots",
		},
		{
			name: "missing_plugin_executable",
			args: func(t *testing.T, e *s130Env) []string {
				oldPlugins := secretsPluginPaths
				t.Cleanup(func() { secretsPluginPaths = oldPlugins })
				secretsPluginPaths = func() map[string]string { return map[string]string{} }
				yubiPath := filepath.Join(t.TempDir(), "yubikey.identity")
				sopsagetest.WriteFakePluginKeyslotFile(t, yubiPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
				return e.args("--signer-keyslot", "yubikey:"+yubiPath)
			},
			want: "signer keyslots",
		},
		{
			name: "duplicate_recipient_via_second_age_file",
			args: func(t *testing.T, e *s130Env) []string {
				dupPath := filepath.Join(t.TempDir(), "same-age.key")
				data, err := os.ReadFile(e.signerID.Path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dupPath, data, 0o600); err != nil {
					t.Fatal(err)
				}
				// Keep the legacy age shorthand and replace the second keyslot
				// with a different path holding the same identity.
				args := []string{
					"--org", "acme",
					"--origin", e.origin,
					"--secrets-dir", e.secretsDir,
					"--hint-out", e.hintPath,
					"--manifest-timeout", cliTestFlowTimeoutSecs,
					"--install-timeout", cliTestFlowTimeoutSecs,
					"--signer-age-identity-file", e.signerID.Path,
					"--signer-keyslot", "age:" + dupPath,
					"--app-age-identity-file", e.appID.Path,
					"--app-keyslot", "age:" + e.appRecovery.Path,
				}
				return args
			},
			want: "duplicate",
		},
		{
			name: "passphrase_keyslot_file_bad_mode",
			args: func(t *testing.T, e *s130Env) []string {
				passPath := filepath.Join(t.TempDir(), "existing-passphrase.age")
				if _, err := sopsage.CreatePassphraseIdentityFile(passPath, []byte("passphrase-123")); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(passPath, 0o644); err != nil {
					t.Fatal(err)
				}
				return e.args("--signer-keyslot", "passphrase:"+passPath)
			},
			want: "signer keyslots",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			var out, errOut bytes.Buffer
			code := run(append([]string{"init", "github"}, tc.args(t, e)...), &out, &errOut)
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("code=%d stdout=%q stderr=%q, want code 1 with %q", code, out.String(), errOut.String(), tc.want)
			}
			if strings.Contains(errOut.String(), "manifest_url=") {
				t.Errorf("manifest flow started despite keyslot preflight refusal: %s", errOut.String())
			}
			for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
				if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
					t.Errorf("wrote %s after refusal", name)
				}
			}
		})
	}

	t.Run("existing passphrase file is checked before the flow without prompting", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		if err := os.MkdirAll(e.secretsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		passPath := filepath.Join(e.secretsDir, "keys", "signer-passphrase.age")
		if err := os.MkdirAll(filepath.Dir(passPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := sopsage.CreatePassphraseIdentityFile(passPath, []byte("existing-passphrase")); err != nil {
			t.Fatal(err)
		}
		var prompts atomic.Int32
		oldSecret := secretsReadSecret
		t.Cleanup(func() { secretsReadSecret = oldSecret })
		secretsReadSecret = func(string) ([]byte, error) {
			prompts.Add(1)
			return []byte("existing-passphrase"), nil
		}
		args := []string{
			"--org", "acme",
			"--origin", e.origin,
			"--secrets-dir", e.secretsDir,
			"--hint-out", e.hintPath,
			"--manifest-timeout", cliTestFlowTimeoutSecs,
			"--install-timeout", cliTestFlowTimeoutSecs,
			"--signer-keyslot", "passphrase:" + passPath,
			"--signer-keyslot", "age:" + e.signerRecovery.Path,
			"--app-age-identity-file", e.appID.Path,
			"--app-keyslot", "age:" + e.appRecovery.Path,
		}
		runCLI := s130StartCLI(args)
		flow := s130StartManifest(t, e, runCLI)
		if got := prompts.Load(); got != 0 {
			t.Fatalf("passphrase prompted %d times before the manifest callback", got)
		}
		flow.sendCallback(t)
		s130InstallFromPage(t, e, runCLI, "")
		if code := runCLI.waitDone(t, cliTestWaitTimeout); code != 0 {
			t.Fatalf("exit=%d stderr=%s", code, runCLI.stderr.String())
		}
		if got := prompts.Load(); got == 0 {
			t.Error("passphrase was never prompted after the manifest conversion")
		}
	})
}

func TestS_161_InitFailedSealCleansUpPassphraseIdentities(t *testing.T) {
	e := s130NewEnv(t, "team", []string{"app"}, false)
	oldProbe := initGithubTPMDevice
	t.Cleanup(func() { initGithubTPMDevice = oldProbe })
	initGithubTPMDevice = func() bool { return false }
	pluginPaths := sopsagetest.FakePluginPaths(t, "yubikey")
	oldPlugins := secretsPluginPaths
	t.Cleanup(func() { secretsPluginPaths = oldPlugins })
	secretsPluginPaths = func() map[string]string { return pluginPaths }
	const pass = "failed-seal-passphrase-sentinel"
	oldSecret := secretsReadSecret
	t.Cleanup(func() { secretsReadSecret = oldSecret })
	secretsReadSecret = s148PassphraseReader(pass)
	for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
		yubiPath := filepath.Join(e.secretsDir, "keys", string(svc)+"-yubikey.identity")
		sopsagetest.WriteFakePluginKeyslotFile(t, yubiPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
	}
	oldSeal := initGithubSealOne
	t.Cleanup(func() { initGithubSealOne = oldSeal })
	initGithubSealOne = func(sopsage.Sealer, secrets.Service, map[string][]byte) (bool, error) {
		return false, errors.New("injected seal failure")
	}
	args := []string{
		"--org", "acme",
		"--origin", e.origin,
		"--secrets-dir", e.secretsDir,
		"--hint-out", e.hintPath,
		"--manifest-timeout", cliTestFlowTimeoutSecs,
		"--install-timeout", cliTestFlowTimeoutSecs,
	}
	runCLI := s130StartCLI(args)
	flow := s130StartManifest(t, e, runCLI)
	flow.sendCallback(t)
	code := runCLI.waitDone(t, cliTestWaitTimeout)
	if code != 1 || !strings.Contains(runCLI.stderr.String(), "seal signer secrets") {
		t.Errorf("exit=%d stderr=%s, want seal signer secrets failure", code, runCLI.stderr.String())
	}
	if strings.Contains(runCLI.stdout.String()+runCLI.stderr.String(), pass) {
		t.Error("passphrase leaked into output")
	}
	for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
		for _, name := range []string{
			filepath.Join(e.secretsDir, "keys", string(svc)+"-passphrase.age"),
			filepath.Join(e.secretsDir, svc.FileName()),
		} {
			if _, err := os.Lstat(name); !os.IsNotExist(err) {
				t.Errorf("failed seal cleanup left %s behind: %v", name, err)
			}
		}
	}
}

func TestS_161_SecretsCommandsValidateSecretsDir(t *testing.T) {
	id1 := sopsagetest.NewIdentity(t)
	id2 := sopsagetest.NewIdentity(t)
	baseDir := s148SecretsDir(t)
	s148SealAgeSet(t, baseDir, secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte("secret-sentinel")}, id1, id2)

	t.Run("mode 0755 refused", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "secrets")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		s148SealAgeSet(t, dir, secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte("secret-sentinel")}, id1, id2)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range [][]string{
			{"secrets", "rotate", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + id1.Path},
			{"secrets", "edit", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + id1.Path},
			{"secrets", "add-keyslot", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + id1.Path, "--add", "age:" + id2.Path},
		} {
			var out, errOut bytes.Buffer
			code := run(cmd, &out, &errOut)
			if code != 1 || !strings.Contains(errOut.String(), "mode 0700") {
				t.Errorf("%v: code=%d stderr=%q, want mode 0700 refusal", cmd[:2], code, errOut.String())
			}
		}
	})
	t.Run("symlink dir refused", func(t *testing.T) {
		linkParent := t.TempDir()
		link := filepath.Join(linkParent, "secrets-link")
		if err := os.Symlink(baseDir, link); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run([]string{"secrets", "rotate", "--service", "signer", "--secrets-dir", link, "--unlock", "age:" + id1.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "not a directory") {
			t.Errorf("symlink dir: code=%d stderr=%q, want refusal", code, errOut.String())
		}
	})
	t.Run("owner mismatch refused", func(t *testing.T) {
		oldEuid := secretsDirEuid
		t.Cleanup(func() { secretsDirEuid = oldEuid })
		secretsDirEuid = func() int { return os.Geteuid() + 1 }
		var out, errOut bytes.Buffer
		code := run([]string{"secrets", "rotate", "--service", "signer", "--secrets-dir", baseDir, "--unlock", "age:" + id1.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "owned by the current user") {
			t.Errorf("owner mismatch: code=%d stderr=%q, want refusal", code, errOut.String())
		}
	})
}

type syntheticPluginCandidateInfo struct {
	size int64
	mode os.FileMode
	sys  any
}

func (f syntheticPluginCandidateInfo) Name() string       { return "age-plugin-tpm" }
func (f syntheticPluginCandidateInfo) Size() int64        { return f.size }
func (f syntheticPluginCandidateInfo) Mode() os.FileMode  { return f.mode }
func (f syntheticPluginCandidateInfo) ModTime() time.Time { return time.Time{} }
func (f syntheticPluginCandidateInfo) IsDir() bool        { return f.mode.IsDir() }
func (f syntheticPluginCandidateInfo) Sys() any           { return f.sys }

func TestS_161_PluginCandidateFiltering(t *testing.T) {
	const euid = 1000
	stat := func(uid uint32) *syscall.Stat_t { return &syscall.Stat_t{Uid: uid} }
	for _, tc := range []struct {
		name string
		info syntheticPluginCandidateInfo
		want bool
	}{
		{"current_owner_executable", syntheticPluginCandidateInfo{size: 100, mode: 0o755, sys: stat(euid)}, true},
		{"root_owner_executable", syntheticPluginCandidateInfo{size: 100, mode: 0o755, sys: stat(0)}, true},
		{"other_owner_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o755, sys: stat(euid + 1)}, false},
		{"non_executable_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o644, sys: stat(euid)}, false},
		{"group_writable_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o775, sys: stat(euid)}, false},
		{"world_writable_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o757, sys: stat(euid)}, false},
		{"setuid_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o755 | os.ModeSetuid, sys: stat(euid)}, false},
		{"setgid_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o755 | os.ModeSetgid, sys: stat(euid)}, false},
		{"symlink_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o755 | os.ModeSymlink, sys: stat(euid)}, false},
		{"directory_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o755 | os.ModeDir, sys: stat(euid)}, false},
		{"empty_refused", syntheticPluginCandidateInfo{size: 0, mode: 0o755, sys: stat(euid)}, false},
		{"missing_stat_refused", syntheticPluginCandidateInfo{size: 100, mode: 0o755}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pluginCandidateAllowed(tc.info, euid); got != tc.want {
				t.Errorf("pluginCandidateAllowed(%+v, %d) = %v, want %v", tc.info, euid, got, tc.want)
			}
		})
	}
}

func TestS_161_DefaultSecretsPluginPathsFiltering(t *testing.T) {
	oldCandidates := secretsPluginCandidates
	oldEuid := secretsPluginEuid
	t.Cleanup(func() {
		secretsPluginCandidates = oldCandidates
		secretsPluginEuid = oldEuid
	})
	secretsPluginEuid = os.Geteuid
	writeCandidate := func(t *testing.T, dir, content string, perm os.FileMode, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, "age-plugin-tpm")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if content != "" {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, os.FileMode(perm)|mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	goodDir := t.TempDir()
	good := writeCandidate(t, goodDir, "#!/bin/sh\nexit 0\n", 0o700, 0)
	setCandidates := func(tpm, yubikey []string) {
		secretsPluginCandidates = map[string][]string{"tpm": tpm, "yubikey": yubikey}
	}

	t.Run("allowed executable selected", func(t *testing.T) {
		setCandidates([]string{good}, nil)
		got := defaultSecretsPluginPaths()
		if got["tpm"] != good || len(got) != 1 {
			t.Errorf("defaultSecretsPluginPaths = %v, want tpm=%q", got, good)
		}
	})

	t.Run("refused candidates skipped", func(t *testing.T) {
		root := t.TempDir()
		linkTarget := writeCandidate(t, filepath.Join(root, "target"), "#!/bin/sh\nexit 0\n", 0o700, 0)
		linkDir := filepath.Join(root, "symlink")
		if err := os.MkdirAll(linkDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(linkDir, "age-plugin-tpm")
		if err := os.Symlink(linkTarget, link); err != nil {
			t.Fatal(err)
		}
		dirCandidate := filepath.Join(root, "directory", "age-plugin-tpm")
		if err := os.MkdirAll(dirCandidate, 0o700); err != nil {
			t.Fatal(err)
		}
		bad := []string{
			link,
			dirCandidate,
			filepath.Join(root, "missing", "age-plugin-tpm"),
			writeCandidate(t, filepath.Join(root, "empty"), "", 0o700, 0),
			writeCandidate(t, filepath.Join(root, "noexec"), "#!/bin/sh\nexit 0\n", 0o644, 0),
			writeCandidate(t, filepath.Join(root, "group-writable"), "#!/bin/sh\nexit 0\n", 0o775, 0),
			writeCandidate(t, filepath.Join(root, "world-writable"), "#!/bin/sh\nexit 0\n", 0o757, 0),
			writeCandidate(t, filepath.Join(root, "setuid"), "#!/bin/sh\nexit 0\n", 0o755, os.ModeSetuid),
			writeCandidate(t, filepath.Join(root, "setgid"), "#!/bin/sh\nexit 0\n", 0o755, os.ModeSetgid),
			good,
		}
		setCandidates(bad, nil)
		got := defaultSecretsPluginPaths()
		if got["tpm"] != good {
			t.Errorf("defaultSecretsPluginPaths = %v, want first allowed candidate %q", got, good)
		}
	})

	t.Run("owner mismatch skipped", func(t *testing.T) {
		secretsPluginEuid = func() int { return os.Geteuid() + 1 }
		setCandidates([]string{good}, []string{good})
		got := defaultSecretsPluginPaths()
		if len(got) != 0 {
			t.Errorf("defaultSecretsPluginPaths with owner mismatch = %v, want empty", got)
		}
		secretsPluginEuid = os.Geteuid
	})

	t.Run("both plugin kinds selected independently", func(t *testing.T) {
		yubiDir := t.TempDir()
		yubi := writeCandidate(t, yubiDir, "#!/bin/sh\nexit 0\n", 0o755, 0)
		if err := os.Rename(yubi, filepath.Join(yubiDir, "age-plugin-yubikey")); err != nil {
			t.Fatal(err)
		}
		yubi = filepath.Join(yubiDir, "age-plugin-yubikey")
		setCandidates([]string{good}, []string{yubi})
		got := defaultSecretsPluginPaths()
		if got["tpm"] != good || got["yubikey"] != yubi || len(got) != 2 {
			t.Errorf("defaultSecretsPluginPaths = %v, want tpm=%q yubikey=%q", got, good, yubi)
		}
	})
}
