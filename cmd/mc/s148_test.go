package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

func s148SecretsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func s148PassphraseReader(pass string) func(string) ([]byte, error) {
	return func(string) ([]byte, error) {
		return []byte(pass), nil
	}
}

func s148NoArgPassphraseReader(pass string) func() ([]byte, error) {
	return func() ([]byte, error) {
		return []byte(pass), nil
	}
}

func s148SealAgeSet(t *testing.T, dir string, svc secrets.Service, values map[string][]byte, ids ...sopsagetest.Identity) {
	t.Helper()
	recipients := make([]string, 0, len(ids))
	for _, id := range ids {
		recipients = append(recipients, id.Recipient)
	}
	sealer := sopsage.Sealer{Dir: dir, Recipients: recipients}
	if err := sealer.Replace(svc, values); err != nil {
		t.Fatalf("seal %s: %v", svc, err)
	}
}

func s148LoadValue(t *testing.T, dir string, svc secrets.Service, name string, ids []age.Identity) string {
	t.Helper()
	bundle, err := sopsage.LoadWithOptions(dir, svc, ids, sopsage.Options{})
	if err != nil {
		t.Fatalf("load %s with keyslot: %v", svc, err)
	}
	defer bundle.Destroy()
	value, err := bundle.Bytes(name)
	if err != nil {
		t.Fatalf("value %s: %v", name, err)
	}
	return string(value)
}

func TestS_148_A3_InitGithubKeyslotSpecs(t *testing.T) {
	t.Run("age shorthand and SSH recovery keyslots seal and unlock", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		sshSigner := sopsagetest.NewSSHIdentityFile(t, "ed25519")
		sshApp := sopsagetest.NewSSHIdentityFile(t, "rsa")
		args := []string{
			"--org", "acme",
			"--origin", e.origin,
			"--secrets-dir", e.secretsDir,
			"--hint-out", e.hintPath,
			"--manifest-timeout", cliTestFlowTimeoutSecs,
			"--install-timeout", cliTestFlowTimeoutSecs,
			"--signer-age-identity-file", e.signerID.Path,
			"--signer-keyslot", "ssh:" + sshSigner.Path,
			"--app-age-identity-file", e.appID.Path,
			"--app-keyslot", "ssh:" + sshApp.Path,
		}
		run := s130StartCLI(args)
		flow := s130StartManifest(t, e, run)
		flow.sendCallback(t)
		s130InstallFromPage(t, e, run, "")
		if code := run.waitDone(t, cliTestWaitTimeout); code != 0 {
			t.Fatalf("exit=%d stderr=%s", code, run.stderr.String())
		}
		signerRecipients, err := sopsage.Recipients(e.secretsDir, secrets.Signer)
		if err != nil || len(signerRecipients) != 2 {
			t.Fatalf("signer recipients = %v err=%v, want 2", signerRecipients, err)
		}
		appRecipients, err := sopsage.Recipients(e.secretsDir, secrets.App)
		if err != nil || len(appRecipients) != 2 {
			t.Fatalf("app recipients = %v err=%v, want 2", appRecipients, err)
		}
		for _, id := range []sopsagetest.Identity{e.signerID} {
			if value := s148LoadValue(t, e.secretsDir, secrets.Signer, secrets.AppPrivateKey, id.Identities); value == "" {
				t.Error("signer key empty via age shorthand")
			}
		}
		if value := s148LoadValue(t, e.secretsDir, secrets.Signer, secrets.AppPrivateKey, sshSigner.Identities); !strings.Contains(value, "PRIVATE KEY-----") {
			t.Error("signer key not readable via SSH keyslot")
		}
		if value := s148LoadValue(t, e.secretsDir, secrets.App, secrets.GitHubWebhookSecret, e.appID.Identities); value == "" {
			t.Error("app webhook empty via age shorthand")
		}
		if value := s148LoadValue(t, e.secretsDir, secrets.App, secrets.GitHubOAuthClientSecret, sshApp.Identities); value == "" {
			t.Error("app oauth secret not readable via RSA SSH keyslot")
		}
		signerBundle, err := sopsage.LoadWithOptions(e.secretsDir, secrets.Signer, sshSigner.Identities, sopsage.Options{})
		if err != nil {
			t.Fatal(err)
		}
		appBundle, err := sopsage.LoadWithOptions(e.secretsDir, secrets.App, sshApp.Identities, sopsage.Options{})
		if err != nil {
			t.Fatal(err)
		}
		secretValues, _, _, _ := s130CommonSecrets(e, signerBundle, appBundle)
		signerBundle.Destroy()
		appBundle.Destroy()
		s130ScanForSecrets(t, "S-148-A3", []string{e.secretsDir, filepath.Dir(e.hintPath), e.env.Dir},
			[]string{run.stdout.String(), run.stderr.String(), strings.Join(args, "\n")}, secretValues)
		if findings, err := secrets.ScanDir(e.secretsDir, nil); err != nil || len(findings) != 0 {
			t.Errorf("secrets dir secret markers: %v err=%v", findings, err)
		}
	})

	t.Run("TPM detected default seals TPM boot and YubiKey recovery", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		oldProbe := initGithubTPMDevice
		t.Cleanup(func() { initGithubTPMDevice = oldProbe })
		initGithubTPMDevice = func() bool { return true }
		pluginPaths := sopsagetest.FakePluginPaths(t, "tpm", "yubikey")
		oldPlugins := secretsPluginPaths
		t.Cleanup(func() { secretsPluginPaths = oldPlugins })
		secretsPluginPaths = func() map[string]string { return pluginPaths }
		tpmFiles := map[secrets.Service]string{}
		yubiFiles := map[secrets.Service]string{}
		for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
			tpmPath := filepath.Join(e.secretsDir, "keys", string(svc)+"-tpm.identity")
			yubiPath := filepath.Join(e.secretsDir, "keys", string(svc)+"-yubikey.identity")
			sopsagetest.WriteFakePluginKeyslotFile(t, tpmPath, "tpm", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
			sopsagetest.WriteFakePluginKeyslotFile(t, yubiPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
			tpmFiles[svc] = tpmPath
			yubiFiles[svc] = yubiPath
		}
		args := []string{
			"--org", "acme",
			"--origin", e.origin,
			"--secrets-dir", e.secretsDir,
			"--hint-out", e.hintPath,
			"--manifest-timeout", cliTestFlowTimeoutSecs,
			"--install-timeout", cliTestFlowTimeoutSecs,
		}
		run := s130StartCLI(args)
		flow := s130StartManifest(t, e, run)
		flow.sendCallback(t)
		s130InstallFromPage(t, e, run, "")
		if code := run.waitDone(t, cliTestWaitTimeout); code != 0 {
			t.Fatalf("exit=%d stderr=%s", code, run.stderr.String())
		}
		for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
			recipients, err := sopsage.Recipients(e.secretsDir, svc)
			if err != nil || len(recipients) != 2 {
				t.Fatalf("%s recipients = %v err=%v, want 2", svc, recipients, err)
			}
			seenTPM, seenYubi := false, false
			for _, r := range recipients {
				if strings.HasPrefix(r, "age1tpm1") {
					seenTPM = true
				}
				if strings.HasPrefix(r, "age1yubikey1") {
					seenYubi = true
				}
			}
			if !seenTPM || !seenYubi {
				t.Errorf("%s default recipients = %v, want tpm+yubikey", svc, recipients)
			}
		}
		opts := sopsage.Options{PluginPaths: pluginPaths}
		for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
			for _, tc := range []struct {
				kind secrets.KeyslotKind
				path string
			}{
				{secrets.KeyslotTPM, tpmFiles[svc]},
				{secrets.KeyslotYubiKey, yubiFiles[svc]},
			} {
				ids, err := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: tc.kind}, tc.path, opts, nil)
				if err != nil {
					t.Fatalf("%s %s unlock: %v", svc, tc.kind, err)
				}
				bundle, err := sopsage.LoadWithOptions(e.secretsDir, svc, ids, opts)
				if err != nil {
					t.Fatalf("%s load with %s: %v", svc, tc.kind, err)
				}
				bundle.Destroy()
			}
		}
		signerIDs, _ := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotTPM}, tpmFiles[secrets.Signer], opts, nil)
		appIDs, _ := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, yubiFiles[secrets.App], opts, nil)
		signerBundle, err := sopsage.LoadWithOptions(e.secretsDir, secrets.Signer, signerIDs, opts)
		if err != nil {
			t.Fatal(err)
		}
		appBundle, err := sopsage.LoadWithOptions(e.secretsDir, secrets.App, appIDs, opts)
		if err != nil {
			t.Fatal(err)
		}
		secretValues, _, _, _ := s130CommonSecrets(e, signerBundle, appBundle)
		signerBundle.Destroy()
		appBundle.Destroy()
		s130ScanForSecrets(t, "S-148-A3", []string{e.secretsDir, filepath.Dir(e.hintPath), e.env.Dir},
			[]string{run.stdout.String(), run.stderr.String(), strings.Join(args, "\n")}, secretValues)
		if findings, err := secrets.ScanDir(e.secretsDir, nil); err != nil || len(findings) != 0 {
			t.Errorf("secrets dir secret markers: %v err=%v", findings, err)
		}
	})

	t.Run("no TPM default sealed boot uses passphrase boot and YubiKey recovery", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		oldProbe := initGithubTPMDevice
		t.Cleanup(func() { initGithubTPMDevice = oldProbe })
		initGithubTPMDevice = func() bool { return false }
		pluginPaths := sopsagetest.FakePluginPaths(t, "yubikey")
		oldPlugins := secretsPluginPaths
		t.Cleanup(func() { secretsPluginPaths = oldPlugins })
		secretsPluginPaths = func() map[string]string { return pluginPaths }
		pass := "sealed-boot-passphrase-sentinel"
		oldSecret := secretsReadSecret
		t.Cleanup(func() { secretsReadSecret = oldSecret })
		secretsReadSecret = s148PassphraseReader(pass)
		yubiFiles := map[secrets.Service]string{}
		for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
			yubiPath := filepath.Join(e.secretsDir, "keys", string(svc)+"-yubikey.identity")
			sopsagetest.WriteFakePluginKeyslotFile(t, yubiPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
			yubiFiles[svc] = yubiPath
		}
		args := []string{
			"--org", "acme",
			"--origin", e.origin,
			"--secrets-dir", e.secretsDir,
			"--hint-out", e.hintPath,
			"--manifest-timeout", cliTestFlowTimeoutSecs,
			"--install-timeout", cliTestFlowTimeoutSecs,
		}
		run := s130StartCLI(args)
		flow := s130StartManifest(t, e, run)
		flow.sendCallback(t)
		s130InstallFromPage(t, e, run, "")
		if code := run.waitDone(t, cliTestWaitTimeout); code != 0 {
			t.Fatalf("exit=%d stderr=%s", code, run.stderr.String())
		}
		opts := sopsage.Options{PluginPaths: pluginPaths}
		for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
			recipients, err := sopsage.Recipients(e.secretsDir, svc)
			if err != nil || len(recipients) != 2 {
				t.Fatalf("%s recipients = %v err=%v, want 2", svc, recipients, err)
			}
			passPath := filepath.Join(e.secretsDir, "keys", string(svc)+"-passphrase.age")
			info, err := os.Lstat(passPath)
			if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
				t.Fatalf("%s passphrase file mode = %v err=%v, want regular 0600", svc, info, err)
			}
			data, err := os.ReadFile(passPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) || bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
				t.Errorf("%s passphrase file is not encrypted", svc)
			}
			passID, err := sopsage.LoadPassphraseIdentityFile(passPath, s148NoArgPassphraseReader(pass))
			if err != nil {
				t.Fatalf("%s passphrase identity: %v", svc, err)
			}
			bundle, err := sopsage.LoadWithOptions(e.secretsDir, svc, []age.Identity{passID}, opts)
			if err != nil {
				t.Fatalf("%s load with passphrase: %v", svc, err)
			}
			bundle.Destroy()
			yubiIDs, err := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, yubiFiles[svc], opts, nil)
			if err != nil {
				t.Fatalf("%s yubikey unlock: %v", svc, err)
			}
			bundle, err = sopsage.LoadWithOptions(e.secretsDir, svc, yubiIDs, opts)
			if err != nil {
				t.Fatalf("%s load with yubikey: %v", svc, err)
			}
			bundle.Destroy()
		}
		passID, err := sopsage.LoadPassphraseIdentityFile(filepath.Join(e.secretsDir, "keys", "signer-passphrase.age"), s148NoArgPassphraseReader(pass))
		if err != nil {
			t.Fatal(err)
		}
		yubiSignerIDs, err := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, yubiFiles[secrets.Signer], opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		signerBundle, err := sopsage.LoadWithOptions(e.secretsDir, secrets.Signer, []age.Identity{passID}, opts)
		if err != nil {
			t.Fatal(err)
		}
		appIDs, err := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, yubiFiles[secrets.App], opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		appBundle, err := sopsage.LoadWithOptions(e.secretsDir, secrets.App, appIDs, opts)
		if err != nil {
			t.Fatal(err)
		}
		secretValues, _, _, _ := s130CommonSecrets(e, signerBundle, appBundle)
		secretValues = append(secretValues, pass)
		signerBundle.Destroy()
		appBundle.Destroy()
		_ = yubiSignerIDs
		s130ScanForSecrets(t, "S-148-A3", []string{e.secretsDir, filepath.Dir(e.hintPath), e.env.Dir},
			[]string{run.stdout.String(), run.stderr.String(), strings.Join(args, "\n")}, secretValues)
		if findings, err := secrets.ScanDir(e.secretsDir, nil); err != nil || len(findings) != 0 {
			t.Errorf("secrets dir secret markers: %v err=%v", findings, err)
		}
	})

	t.Run("refuses fewer than two keyslots before the manifest flow", func(t *testing.T) {
		for _, mode := range []string{"keyslot", "legacy"} {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			var args []string
			if mode == "keyslot" {
				args = []string{"--org", "acme", "--origin", e.origin, "--secrets-dir", e.secretsDir, "--hint-out", e.hintPath,
					"--signer-keyslot", "age:" + e.signerID.Path, "--app-keyslot", "age:" + e.appID.Path}
			} else {
				args = []string{"--org", "acme", "--origin", e.origin, "--secrets-dir", e.secretsDir, "--hint-out", e.hintPath,
					"--signer-age-identity-file", e.signerID.Path, "--app-age-identity-file", e.appID.Path}
			}
			var out, errOut bytes.Buffer
			code := run(append([]string{"init", "github"}, args...), &out, &errOut)
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "at least two keyslots") {
				t.Errorf("%s: code=%d stdout=%q stderr=%q", mode, code, out.String(), errOut.String())
			}
			if strings.Contains(errOut.String(), "manifest_url=") {
				t.Errorf("%s: manifest flow started despite keyslot refusal", mode)
			}
			for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
				if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
					t.Errorf("%s: wrote %s after refusal", mode, name)
				}
			}
		}
	})
}

func TestS_148_A2_SecretsCommands(t *testing.T) {
	t.Run("rotate rewrites a two-keyslot file and refuses wrong unlock or single keyslot", func(t *testing.T) {
		dir := s148SecretsDir(t)
		id1 := sopsagetest.NewIdentity(t)
		id2 := sopsagetest.NewIdentity(t)
		const sentinel = "rotate-secret-sentinel-71ab"
		s148SealAgeSet(t, dir, secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(sentinel)}, id1, id2)
		path := filepath.Join(dir, secrets.Signer.FileName())
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run([]string{"secrets", "rotate", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + id1.Path}, &out, &errOut)
		if code != 0 {
			t.Fatalf("rotate exit=%d stderr=%s", code, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), sentinel) {
			t.Error("rotate output leaked a secret value")
		}
		if !strings.Contains(out.String(), "keyslots=2") {
			t.Errorf("rotate output = %q", out.String())
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(before, after) {
			t.Error("rotate did not rewrite the SOPS file")
		}
		if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("rotated mode = %v err=%v, want 0600", info, err)
		}
		if got := s148LoadValue(t, dir, secrets.Signer, secrets.AppPrivateKey, id2.Identities); got != sentinel {
			t.Errorf("rotated value = %q", got)
		}
		wrong := sopsagetest.NewIdentity(t)
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "rotate", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + wrong.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "decryption failed") {
			t.Errorf("wrong unlock rotate code=%d stderr=%q", code, errOut.String())
		}
		unchanged, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, unchanged) {
			t.Error("wrong unlock rotate changed the file")
		}

		singleDir := s148SecretsDir(t)
		workerID := sopsagetest.NewIdentity(t)
		s148SealAgeSet(t, singleDir, secrets.Worker, map[string][]byte{secrets.WorkerModelAPIKey: []byte(sentinel)}, workerID)
		workerPath := filepath.Join(singleDir, secrets.Worker.FileName())
		singleBefore, err := os.ReadFile(workerPath)
		if err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "rotate", "--service", "worker", "--secrets-dir", singleDir, "--unlock", "age:" + workerID.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "at least two keyslots") {
			t.Errorf("single keyslot rotate code=%d stderr=%q", code, errOut.String())
		}
		if afterSingle, _ := os.ReadFile(workerPath); !bytes.Equal(singleBefore, afterSingle) {
			t.Error("refused rotate changed the file")
		}

		// A symlinked service file is refused without touching its target.
		realDir := s148SecretsDir(t)
		s148SealAgeSet(t, realDir, secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(sentinel)}, id1, id2)
		realPath := filepath.Join(realDir, secrets.Signer.FileName())
		realBefore, err := os.ReadFile(realPath)
		if err != nil {
			t.Fatal(err)
		}
		symDir := s148SecretsDir(t)
		if err := os.Symlink(realPath, filepath.Join(symDir, secrets.Signer.FileName())); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "rotate", "--service", "signer", "--secrets-dir", symDir, "--unlock", "age:" + id1.Path}, &out, &errOut)
		if code != 1 {
			t.Errorf("symlink rotate code=%d stderr=%q, want refusal", code, errOut.String())
		}
		if afterReal, _ := os.ReadFile(realPath); !bytes.Equal(realBefore, afterReal) {
			t.Error("symlink rotate changed the target file")
		}

	})

	t.Run("add-keyslot preserves values, adds SSH, passphrase and YubiKey, and refuses wrong unlock", func(t *testing.T) {
		dir := s148SecretsDir(t)
		id1 := sopsagetest.NewIdentity(t)
		id2 := sopsagetest.NewIdentity(t)
		const sentinel = "add-keyslot-sentinel-2c91"
		s148SealAgeSet(t, dir, secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(sentinel)}, id1, id2)
		path := filepath.Join(dir, secrets.Signer.FileName())

		sshID := sopsagetest.NewSSHIdentityFile(t, "ed25519")
		var out, errOut bytes.Buffer
		code := run([]string{"secrets", "add-keyslot", "--service", "signer", "--secrets-dir", dir,
			"--unlock", "age:" + id1.Path, "--add", "ssh:" + sshID.Path}, &out, &errOut)
		if code != 0 || !strings.Contains(out.String(), "keyslots=3") {
			t.Fatalf("add ssh code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		if got := s148LoadValue(t, dir, secrets.Signer, secrets.AppPrivateKey, sshID.Identities); got != sentinel {
			t.Errorf("value via added SSH keyslot = %q", got)
		}
		afterAdd, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// Duplicate keyslot is refused without a write.
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "add-keyslot", "--service", "signer", "--secrets-dir", dir,
			"--unlock", "age:" + id1.Path, "--add", "ssh:" + sshID.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "duplicate") {
			t.Errorf("duplicate add code=%d err=%q", code, errOut.String())
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(afterAdd, got) {
			t.Error("duplicate add changed the file")
		}

		// Wrong unlock refuses without write, even when adding a new keyslot.
		wrong := sopsagetest.NewIdentity(t)
		otherSSH := sopsagetest.NewSSHIdentityFile(t, "ed25519")
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "add-keyslot", "--service", "signer", "--secrets-dir", dir,
			"--unlock", "age:" + wrong.Path, "--add", "ssh:" + otherSSH.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "decryption failed") {
			t.Errorf("wrong unlock add code=%d err=%q", code, errOut.String())
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(afterAdd, got) {
			t.Error("wrong unlock add changed the file")
		}

		// Add a new passphrase keyslot interactively (prompt seam).
		const pass = "add-passphrase-sentinel-9f30"
		oldSecret := secretsReadSecret
		t.Cleanup(func() { secretsReadSecret = oldSecret })
		secretsReadSecret = s148PassphraseReader(pass)
		passPath := filepath.Join(t.TempDir(), "boot.age")
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "add-keyslot", "--service", "signer", "--secrets-dir", dir,
			"--unlock", "age:" + id1.Path, "--add", "passphrase:" + passPath}, &out, &errOut)
		if code != 0 || !strings.Contains(out.String(), "keyslots=4") {
			t.Fatalf("add passphrase code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), pass) || strings.Contains(out.String()+errOut.String(), sentinel) {
			t.Error("add passphrase output leaked secret material")
		}
		if info, err := os.Lstat(passPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("passphrase file mode = %v err=%v", info, err)
		}
		passID, err := sopsage.LoadPassphraseIdentityFile(passPath, s148NoArgPassphraseReader(pass))
		if err != nil {
			t.Fatalf("passphrase identity: %v", err)
		}
		if got := s148LoadValue(t, dir, secrets.Signer, secrets.AppPrivateKey, []age.Identity{passID}); got != sentinel {
			t.Errorf("value via passphrase = %q", got)
		}

		// Add a fake YubiKey keyslot; the plugin allowlist is explicit.
		pluginPaths := sopsagetest.FakePluginPaths(t, "yubikey")
		oldPlugins := secretsPluginPaths
		t.Cleanup(func() { secretsPluginPaths = oldPlugins })
		secretsPluginPaths = func() map[string]string { return pluginPaths }
		yubiPath := filepath.Join(t.TempDir(), "yubi.identity")
		sopsagetest.WriteFakePluginKeyslotFile(t, yubiPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "add-keyslot", "--service", "signer", "--secrets-dir", dir,
			"--unlock", "age:" + id2.Path, "--add", "yubikey:" + yubiPath}, &out, &errOut)
		if code != 0 || !strings.Contains(out.String(), "keyslots=5") {
			t.Fatalf("add yubikey code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		opts := sopsage.Options{PluginPaths: pluginPaths}
		yubiIDs, err := sopsage.UnlockKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, yubiPath, opts, nil)
		if err != nil {
			t.Fatalf("yubikey unlock: %v", err)
		}
		bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, yubiIDs, opts)
		if err != nil {
			t.Fatalf("load via yubikey: %v", err)
		}
		value, _ := bundle.Bytes(secrets.AppPrivateKey)
		if string(value) != sentinel {
			t.Errorf("value via yubikey = %q", value)
		}
		bundle.Destroy()
		if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("added file mode = %v err=%v, want 0600", info, err)
		}
	})

	t.Run("edit updates hidden prompted values and refuses wrong unlock without prompting or writing", func(t *testing.T) {
		dir := s148SecretsDir(t)
		id1 := sopsagetest.NewIdentity(t)
		id2 := sopsagetest.NewIdentity(t)
		const oldValue = "edit-old-sentinel-1102"
		const newValue = "edit-new-sentinel-4b77"
		s148SealAgeSet(t, dir, secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(oldValue)}, id1, id2)
		path := filepath.Join(dir, secrets.Signer.FileName())
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		oldPublic := secretsReadPublic
		oldSecret := secretsReadSecret
		t.Cleanup(func() {
			secretsReadPublic = oldPublic
			secretsReadSecret = oldSecret
		})
		publicCalls, secretCalls := 0, 0
		secretsReadPublic = func(string) ([]byte, error) {
			publicCalls++
			if publicCalls == 1 {
				return []byte("new_key"), nil
			}
			return []byte(""), nil
		}
		secretsReadSecret = func(string) ([]byte, error) {
			secretCalls++
			return []byte(newValue), nil
		}
		var out, errOut bytes.Buffer
		code := run([]string{"secrets", "edit", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + id1.Path}, &out, &errOut)
		if code != 0 {
			t.Fatalf("edit code=%d stderr=%q", code, errOut.String())
		}
		if publicCalls != 2 || secretCalls != 1 {
			t.Errorf("edit prompts public=%d secret=%d, want 2/1", publicCalls, secretCalls)
		}
		if strings.Contains(out.String()+errOut.String(), oldValue) || strings.Contains(out.String()+errOut.String(), newValue) {
			t.Error("edit output leaked a secret value")
		}
		if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("edited mode = %v err=%v, want 0600", info, err)
		}
		if got := s148LoadValue(t, dir, secrets.Signer, secrets.AppPrivateKey, id2.Identities); got != oldValue {
			t.Errorf("existing value after edit = %q", got)
		}
		if got := s148LoadValue(t, dir, secrets.Signer, "new_key", id2.Identities); got != newValue {
			t.Errorf("new value after edit = %q", got)
		}
		afterEdit, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		// Wrong unlock must fail before prompting or writing.
		publicCalls, secretCalls = 0, 0
		wrong := sopsagetest.NewIdentity(t)
		out.Reset()
		errOut.Reset()
		code = run([]string{"secrets", "edit", "--service", "signer", "--secrets-dir", dir, "--unlock", "age:" + wrong.Path}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "decryption failed") {
			t.Errorf("wrong unlock edit code=%d err=%q", code, errOut.String())
		}
		if publicCalls != 0 || secretCalls != 0 {
			t.Errorf("wrong unlock edit prompted public=%d secret=%d, want 0/0", publicCalls, secretCalls)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(afterEdit, got) {
			t.Error("wrong unlock edit changed the file")
		}
		if bytes.Equal(before, afterEdit) {
			t.Error("successful edit did not rewrite the file")
		}

		// Passphrase unlock is interactive via the PTTY seam, never argv/stdin.
		passDir := s148SecretsDir(t)
		passPath := filepath.Join(t.TempDir(), "pass.age")
		const pass = "edit-passphrase-sentinel-31d8"
		passRecipient, err := sopsage.CreatePassphraseIdentityFile(passPath, []byte(pass))
		if err != nil {
			t.Fatal(err)
		}
		sealer := sopsage.Sealer{Dir: passDir, Recipients: []string{passRecipient, id2.Recipient}}
		if err := sealer.Replace(secrets.Worker, map[string][]byte{secrets.WorkerModelAPIKey: []byte(oldValue)}); err != nil {
			t.Fatal(err)
		}
		publicCalls, secretCalls = 0, 0
		secretsReadPublic = func(string) ([]byte, error) {
			publicCalls++
			if publicCalls == 1 {
				return []byte("model_api_key"), nil
			}
			return []byte(""), nil
		}
		secretsReadSecret = func(prompt string) ([]byte, error) {
			secretCalls++
			if strings.Contains(prompt, "Passphrase") {
				return []byte(pass), nil
			}
			return []byte(newValue), nil
		}
		out.Reset()
		errOut.Reset()
		passArgs := []string{"secrets", "edit", "--service", "worker", "--secrets-dir", passDir, "--unlock", "passphrase:" + passPath}
		code = run(passArgs, &out, &errOut)
		if code != 0 {
			t.Fatalf("passphrase edit code=%d stderr=%q", code, errOut.String())
		}
		if strings.Contains(strings.Join(passArgs, "\n"), pass) || strings.Contains(out.String()+errOut.String(), pass) {
			t.Error("passphrase leaked into argv or output")
		}
		if got := s148LoadValue(t, passDir, secrets.Worker, secrets.WorkerModelAPIKey, id2.Identities); got != newValue {
			t.Errorf("passphrase edit value = %q", got)
		}
	})
}

func TestS_148_A4_DevAgeKeyFilePathUnchanged(t *testing.T) {
	stackDir := t.TempDir()
	req := devstack.ProvisionRequest{StackDir: stackDir, ModelURL: "http://127.0.0.1:18080"}
	if err := provisionDevWorkerSecret(context.Background(), req); err != nil {
		t.Fatalf("provisionDevWorkerSecret: %v", err)
	}
	if err := provisionDevAppSecret(context.Background(), req); err != nil {
		t.Fatalf("provisionDevAppSecret: %v", err)
	}
	secretsDir := filepath.Join(stackDir, "secrets")
	for _, tc := range []struct {
		svc     secrets.Service
		keyFile string
		keyName string
	}{
		{secrets.Worker, "worker.agekey", secrets.WorkerModelAPIKey},
		{secrets.App, "app.agekey", secrets.GitHubWebhookSecret},
	} {
		recipients, err := sopsage.Recipients(secretsDir, tc.svc)
		if err != nil {
			t.Fatalf("dev %s Recipients: %v", tc.svc, err)
		}
		if len(recipients) != 1 || !strings.HasPrefix(recipients[0], "age1") {
			t.Fatalf("dev %s recipients = %v, want one age key-file keyslot", tc.svc, recipients)
		}
		ids, err := secrets.LoadIdentityFile(filepath.Join(stackDir, "keys", tc.keyFile))
		if err != nil {
			t.Fatalf("dev %s identity: %v", tc.svc, err)
		}
		if got := s148LoadValue(t, secretsDir, tc.svc, tc.keyName, ids); got == "" {
			t.Errorf("dev %s value empty", tc.svc)
		}
		if sopsage.ValidateKeyslotSet(recipients) == nil {
			t.Errorf("dev %s single keyslot unexpectedly passed the init two-keyslot rule", tc.svc)
		}
	}
	workerIDs, err := secrets.LoadIdentityFile(filepath.Join(stackDir, "keys", "worker.agekey"))
	if err != nil {
		t.Fatalf("dev worker identity: %v", err)
	}
	if got := s148LoadValue(t, secretsDir, secrets.Worker, secrets.WorkerModelAPIKeyHosts, workerIDs); got != "127.0.0.1:18080" {
		t.Errorf("dev worker model key hosts = %q, want loopback host:port binding", got)
	}
	// The dev files keep only the age key files in keys/.
	entries, err := os.ReadDir(filepath.Join(stackDir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "worker.agekey" && entry.Name() != "app.agekey" {
			t.Errorf("dev keys dir has unexpected file %s", entry.Name())
		}
	}
}
