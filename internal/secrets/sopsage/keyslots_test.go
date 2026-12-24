package sopsage_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

func TestMain(m *testing.M) {
	sopsagetest.HandleFakePluginArgs()
	os.Exit(m.Run())
}

type testKeyslot struct {
	kind       secrets.KeyslotKind
	path       string
	recipient  string
	identities []age.Identity
	plugin     bool
}

func testPassphraseIdentity(t *testing.T, pass string) testKeyslot {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "passphrase.age")
	recipient, err := sopsage.CreatePassphraseIdentityFile(path, []byte(pass))
	if err != nil {
		t.Fatalf("CreatePassphraseIdentityFile: %v", err)
	}
	id, err := sopsage.LoadPassphraseIdentityFile(path, func() ([]byte, error) {
		return []byte(pass), nil
	})
	if err != nil {
		t.Fatalf("LoadPassphraseIdentityFile: %v", err)
	}
	return testKeyslot{kind: secrets.KeyslotPassphrase, path: path, recipient: recipient, identities: []age.Identity{id}}
}

func testPluginKeyslot(t *testing.T, kind secrets.KeyslotKind, identityMode, recipientMode byte, opts sopsage.Options) testKeyslot {
	t.Helper()
	path := filepath.Join(t.TempDir(), string(kind)+".identity")
	fake := sopsagetest.WriteFakePluginKeyslotFile(t, path, string(kind), identityMode, recipientMode)
	identity, _, err := sopsage.LoadPluginKeyslotFile(path, kind, opts)
	if err != nil {
		t.Fatalf("LoadPluginKeyslotFile: %v", err)
	}
	return testKeyslot{
		kind:       kind,
		path:       path,
		recipient:  fake.Recipient,
		identities: []age.Identity{identity},
		plugin:     true,
	}
}

func TestS_148_A1_MultiKeyslotRoundTrip(t *testing.T) {
	ageID := sopsagetest.NewIdentity(t)
	sshEd := sopsagetest.NewSSHIdentityFile(t, "ed25519")
	sshRSA := sopsagetest.NewSSHIdentityFile(t, "rsa")
	pass := testPassphraseIdentity(t, "correct-horse-battery-staple")
	pluginPaths := sopsagetest.FakePluginPaths(t, "tpm", "yubikey")
	opts := sopsage.Options{PluginPaths: pluginPaths}
	tpm := testPluginKeyslot(t, secrets.KeyslotTPM, sopsagetest.FakeModeOK, sopsagetest.FakeModeOK, opts)
	yubi := testPluginKeyslot(t, secrets.KeyslotYubiKey, sopsagetest.FakeModeOK, sopsagetest.FakeModeOK, opts)

	dir := t.TempDir()
	recipients := []string{ageID.Recipient, sshEd.Recipient, sshRSA.Recipient, pass.recipient, tpm.recipient, yubi.recipient}
	sealer := sopsage.Sealer{Dir: dir, Recipients: recipients, PluginPaths: pluginPaths}
	if err := sealer.Replace(secrets.Signer, map[string][]byte{
		secrets.AppPrivateKey: []byte(marker),
		"beta":                []byte(secondMarker),
	}); err != nil {
		t.Fatalf("seal multi-keyslot: %v", err)
	}
	gotRecipients, err := sopsage.Recipients(dir, secrets.Signer)
	if err != nil {
		t.Fatalf("Recipients: %v", err)
	}
	if len(gotRecipients) != len(recipients) {
		t.Fatalf("recipients = %v, want %d keyslots", gotRecipients, len(recipients))
	}
	if info, err := os.Lstat(filepath.Join(dir, secrets.Signer.FileName())); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("sealed file mode = %v err=%v, want 0600", info, err)
	}

	type unlockCase struct {
		name       string
		identities []age.Identity
		opts       sopsage.Options
	}
	cases := []unlockCase{
		{"age", ageID.Identities, opts},
		{"ssh_ed25519", sshEd.Identities, opts},
		{"ssh_rsa", sshRSA.Identities, opts},
		{"passphrase", pass.identities, opts},
		{"tpm", tpm.identities, opts},
		{"yubikey", yubi.identities, opts},
	}
	for _, tc := range cases {
		t.Run("unlock_"+tc.name, func(t *testing.T) {
			bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, tc.identities, tc.opts)
			if err != nil {
				t.Fatalf("load with %s: %v", tc.name, err)
			}
			defer bundle.Destroy()
			val, err := bundle.Bytes(secrets.AppPrivateKey)
			if err != nil || string(val) != marker {
				t.Errorf("value = %q err=%v, want marker", val, err)
			}
			beta, err := bundle.Bytes("beta")
			if err != nil || string(beta) != secondMarker {
				t.Errorf("beta = %q err=%v", beta, err)
			}
		})
	}

	// Wrong, missing and not-allowlisted keyslots fail closed.
	wrong := sopsagetest.NewIdentity(t)
	if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, wrong.Identities, opts); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
		t.Errorf("wrong age keyslot: bundle=%v err=%v, want ErrDecrypt", bundle, err)
	}
	if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, nil, opts); !errors.Is(err, secrets.ErrIdentity) || bundle != nil {
		t.Errorf("missing keyslot: bundle=%v err=%v, want ErrIdentity", bundle, err)
	}
	wrongOpts := sopsage.Options{PluginPaths: sopsagetest.FakePluginPaths(t, "tpm")}
	wrongTypePaths := sopsagetest.FakePluginPaths(t, "yubikey")
	wrongTypePath := filepath.Join(t.TempDir(), "yubikey.identity")
	sopsagetest.WriteFakePluginKeyslotFile(t, wrongTypePath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
	wrongTypeID, _, err := sopsage.LoadPluginKeyslotFile(wrongTypePath, secrets.KeyslotYubiKey, sopsage.Options{PluginPaths: wrongTypePaths})
	if err != nil {
		t.Fatal(err)
	}
	if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, []age.Identity{wrongTypeID}, wrongOpts); err == nil || bundle != nil {
		t.Errorf("not-allowlisted plugin unlock succeeded: bundle=%v err=%v", bundle, err)
	}
	wrongSeedPath := filepath.Join(t.TempDir(), "wrong-yubikey.identity")
	sopsagetest.WriteFakePluginKeyslotFile(t, wrongSeedPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
	wrongSeedID, _, err := sopsage.LoadPluginKeyslotFile(wrongSeedPath, secrets.KeyslotYubiKey, opts)
	if err != nil {
		t.Fatal(err)
	}
	if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, []age.Identity{wrongSeedID}, opts); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
		t.Errorf("wrong yubikey keyslot: bundle=%v err=%v, want ErrDecrypt", bundle, err)
	}
}

func TestS_148_A1_PluginFailuresFailClosed(t *testing.T) {
	opts := func(t *testing.T, kinds ...string) sopsage.Options {
		t.Helper()
		return sopsage.Options{PluginPaths: sopsagetest.FakePluginPaths(t, kinds...)}
	}
	t.Run("touch denial at seal writes nothing", func(t *testing.T) {
		o := opts(t, "tpm")
		tpm := testPluginKeyslot(t, secrets.KeyslotTPM, sopsagetest.FakeModeOK, sopsagetest.FakeModeDeny, o)
		ageID := sopsagetest.NewIdentity(t)
		dir := t.TempDir()
		sealer := sopsage.Sealer{Dir: dir, Recipients: []string{ageID.Recipient, tpm.recipient}, PluginPaths: o.PluginPaths}
		err := sealer.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)})
		if err == nil {
			t.Fatal("seal with denied plugin touch succeeded")
		}
		if _, statErr := os.Lstat(filepath.Join(dir, secrets.Signer.FileName())); !os.IsNotExist(statErr) {
			t.Errorf("failed seal left a file behind: %v", statErr)
		}
	})
	sealOK := func(t *testing.T, yubiIdentityMode, yubiRecipientMode byte, o sopsage.Options) (string, string, testKeyslot) {
		t.Helper()
		ageID := sopsagetest.NewIdentity(t)
		yubi := testPluginKeyslot(t, secrets.KeyslotYubiKey, yubiIdentityMode, yubiRecipientMode, o)
		dir := t.TempDir()
		sealer := sopsage.Sealer{Dir: dir, Recipients: []string{ageID.Recipient, yubi.recipient}, PluginPaths: o.PluginPaths}
		if err := sealer.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err != nil {
			t.Fatalf("seal base: %v", err)
		}
		return dir, ageID.Path, yubi
	}
	t.Run("identity touch denial fails closed", func(t *testing.T) {
		o := opts(t, "yubikey")
		dir, _, yubi := sealOK(t, sopsagetest.FakeModeDeny, sopsagetest.FakeModeOK, o)
		if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, yubi.identities, o); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
			t.Errorf("denied touch load: bundle=%v err=%v, want ErrDecrypt", bundle, err)
		}
	})
	t.Run("plugin crash fails closed", func(t *testing.T) {
		o := opts(t, "yubikey")
		dir, _, yubi := sealOK(t, sopsagetest.FakeModeCrash, sopsagetest.FakeModeOK, o)
		if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, yubi.identities, o); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
			t.Errorf("crashing plugin load: bundle=%v err=%v, want ErrDecrypt", bundle, err)
		}
	})
	t.Run("confirm touch denial and approval", func(t *testing.T) {
		o := opts(t, "yubikey")
		dir, _, yubi := sealOK(t, sopsagetest.FakeModeConfirm, sopsagetest.FakeModeOK, o)
		denyOpts := sopsage.Options{PluginPaths: o.PluginPaths, UI: &sopsage.PluginUI{
			Confirm: func(_, _, _, _ string) (bool, error) { return false, nil },
		}}
		if bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, yubi.identities, denyOpts); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
			t.Errorf("declined touch load: bundle=%v err=%v, want ErrDecrypt", bundle, err)
		}
		approveOpts := sopsage.Options{PluginPaths: o.PluginPaths, UI: &sopsage.PluginUI{
			Confirm:        func(_, _, _, _ string) (bool, error) { return true, nil },
			DisplayMessage: func(_, _ string) error { return nil },
		}}
		bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, yubi.identities, approveOpts)
		if err != nil {
			t.Fatalf("approved touch load: %v", err)
		}
		bundle.Destroy()
	})
	t.Run("missing plugin executable fails closed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "yubikey.identity")
		sopsagetest.WriteFakePluginKeyslotFile(t, path, "yubikey", 0, 0)
		if _, _, err := sopsage.LoadPluginKeyslotFile(path, secrets.KeyslotYubiKey, sopsage.Options{}); !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("missing allowlist error = %v, want ErrIdentity", err)
		}
		missing := sopsage.Options{PluginPaths: map[string]string{"yubikey": "/nonexistent/age-plugin-yubikey"}}
		if _, _, err := sopsage.LoadPluginKeyslotFile(path, secrets.KeyslotYubiKey, missing); !errors.Is(err, secrets.ErrIdentity) {
			t.Errorf("missing executable error = %v, want ErrIdentity", err)
		}
	})
	t.Run("PATH is never used to find plugins", func(t *testing.T) {
		dir := t.TempDir()
		markerPath := filepath.Join(dir, "ran")
		script := filepath.Join(dir, "age-plugin-tpm")
		body := "#!/bin/sh\ntouch '" + markerPath + "'\nexit 1\n"
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		path := filepath.Join(dir, "tpm.identity")
		sopsagetest.WriteFakePluginKeyslotFile(t, path, "tpm", 0, 0)
		if _, _, err := sopsage.LoadPluginKeyslotFile(path, secrets.KeyslotTPM, sopsage.Options{}); err == nil {
			t.Fatal("plugin loaded without allowlist")
		}
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Errorf("PATH plugin executed (stat marker err=%v)", err)
		}
	})
}

func TestS_148_A1_MetadataKeyTypeEnvAndDefaultRefusals(t *testing.T) {
	ageID := sopsagetest.NewIdentity(t)
	dir := t.TempDir()
	sopsagetest.Seal(t, dir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), ageID)
	path := filepath.Join(dir, secrets.Signer.FileName())

	meta := func(doc map[string]any) map[string]any {
		return doc["sops"].(map[string]any)
	}
	if entry, err := os.ReadFile(path); err != nil || !bytes.Contains(entry, []byte("ENC[AES256_GCM")) {
		t.Fatalf("base seal invalid: %v", err)
	}
	for _, tc := range []struct {
		name string
		add  string
	}{
		{"unknown_plugin_recipient", "age1foo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"},
		{"identity_as_recipient", "AGE-PLUGIN-TPM-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"},
		{"hybrid_recipient", "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"},
		{"non_age_recipient", "cztr46v8h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			sopsagetest.Seal(t, d, secrets.Signer, secrets.AppPrivateKey, []byte(marker), ageID)
			p := filepath.Join(d, secrets.Signer.FileName())
			doc := readYAML(t, p)
			ageList := meta(doc)["age"].([]any)
			entry := ageList[0].(map[string]any)
			entry["recipient"] = tc.add
			writeYAML(t, p, doc)
			if bundle, err := sopsage.LoadWithOptions(d, secrets.Signer, ageID.Identities, sopsage.Options{}); !errors.Is(err, secrets.ErrFormat) || bundle != nil {
				t.Errorf("load with %s recipient: bundle=%v err=%v, want ErrFormat", tc.name, bundle, err)
			}
		})
	}

	t.Run("age_entry_wrong_ciphertext_refused", func(t *testing.T) {
		d := t.TempDir()
		sopsagetest.Seal(t, d, secrets.Signer, secrets.AppPrivateKey, []byte(marker), ageID)
		p := filepath.Join(d, secrets.Signer.FileName())
		doc := readYAML(t, p)
		meta(doc)["age"] = []any{map[string]any{"recipient": ageID.Recipient, "enc": "unused"}}
		writeYAML(t, p, doc)
		// A valid single age entry is still refused because its data key
		// ciphertext does not match, not because of the shape.
		if _, err := sopsage.LoadWithOptions(d, secrets.Signer, ageID.Identities, sopsage.Options{}); err == nil {
			t.Fatal("replaced age ciphertext decrypted")
		}
	})

	t.Run("non_age_metadata_refused", func(t *testing.T) {
		d := t.TempDir()
		sopsagetest.Seal(t, d, secrets.Signer, secrets.AppPrivateKey, []byte(marker), ageID)
		p := filepath.Join(d, secrets.Signer.FileName())
		doc := readYAML(t, p)
		meta(doc)["pgp"] = []any{map[string]any{
			"created_at": "2026-01-01T00:00:00Z",
			"enc":        "unused",
			"fp":         "0123456789ABCDEF0123456789ABCDEF01234567",
		}}
		writeYAML(t, p, doc)
		if bundle, err := sopsage.LoadWithOptions(d, secrets.Signer, ageID.Identities, sopsage.Options{}); !errors.Is(err, secrets.ErrFormat) || bundle != nil {
			t.Errorf("load with pgp key group: bundle=%v err=%v, want ErrFormat", bundle, err)
		}
	})

	// Environment SOPS age variables and default identity paths are ignored
	// even when they point at the right identity or executable.
	right := sopsagetest.NewIdentity(t)
	t.Setenv("SOPS_AGE_KEY", readFileString(t, right.Path))
	t.Setenv("SOPS_AGE_KEY_FILE", right.Path)
	home := t.TempDir()
	configDir := filepath.Join(home, ".config", "sops", "age")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "keys.txt"), []byte(readFileString(t, right.Path)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	envDir := t.TempDir()
	sopsagetest.Seal(t, envDir, secrets.Signer, secrets.AppPrivateKey, []byte(marker), right)
	if bundle, err := sopsage.LoadWithOptions(envDir, secrets.Signer, ageID.Identities, sopsage.Options{}); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
		t.Errorf("SOPS age env/default path opened file: bundle=%v err=%v, want ErrDecrypt", bundle, err)
	}
}

func TestS_161_PluginProtocolIOTimeoutAndBodyCap(t *testing.T) {
	t.Run("hung plugin read times out", func(t *testing.T) {
		pluginPaths := sopsagetest.FakePluginPaths(t, "tpm")
		path := filepath.Join(t.TempDir(), "tpm.identity")
		fake := sopsagetest.WriteFakePluginKeyslotFile(t, path, "tpm", sopsagetest.FakeModeHang, sopsagetest.FakeModeOK)
		ageID := sopsagetest.NewIdentity(t)
		dir := t.TempDir()
		sealer := sopsage.Sealer{Dir: dir, Recipients: []string{ageID.Recipient, fake.Recipient}, PluginPaths: pluginPaths}
		if err := sealer.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err != nil {
			t.Fatalf("seal with healthy recipient: %v", err)
		}
		opts := sopsage.Options{PluginPaths: pluginPaths, PluginIOTimeout: 200 * time.Millisecond}
		identity, _, err := sopsage.LoadPluginKeyslotFile(path, secrets.KeyslotTPM, opts)
		if err != nil {
			t.Fatalf("LoadPluginKeyslotFile hang identity: %v", err)
		}
		start := time.Now()
		bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, []age.Identity{identity}, opts)
		if err == nil || bundle != nil || !errors.Is(err, secrets.ErrDecrypt) {
			t.Errorf("hung plugin load: bundle=%v err=%v, want nil + ErrDecrypt", bundle, err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("hung plugin load took %s, want bounded by the configured timeout", elapsed)
		}
	})

	t.Run("oversized plugin stanza body fails closed", func(t *testing.T) {
		pluginPaths := sopsagetest.FakePluginPaths(t, "yubikey")
		path := filepath.Join(t.TempDir(), "yubikey.identity")
		fake := sopsagetest.WriteFakePluginKeyslotFile(t, path, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeHugeBody)
		ageID := sopsagetest.NewIdentity(t)
		dir := t.TempDir()
		sealer := sopsage.Sealer{Dir: dir, Recipients: []string{ageID.Recipient, fake.Recipient}, PluginPaths: pluginPaths}
		if err := sealer.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err == nil {
			t.Fatal("seal with oversized plugin stanza body succeeded")
		}
		if _, err := os.Lstat(filepath.Join(dir, secrets.Signer.FileName())); !os.IsNotExist(err) {
			t.Errorf("failed seal left a file behind: %v", err)
		}
	})
}

func TestS_161_SealingAndRewriteHonorPluginIOTimeout(t *testing.T) {
	const shortTimeout = 200 * time.Millisecond
	const maxElapsed = 5 * time.Second
	t.Run("seal recipient wrap", func(t *testing.T) {
		pluginPaths := sopsagetest.FakePluginPaths(t, "tpm")
		path := filepath.Join(t.TempDir(), "tpm.identity")
		fake := sopsagetest.WriteFakePluginKeyslotFile(t, path, "tpm", sopsagetest.FakeModeOK, sopsagetest.FakeModeHang)
		ageID := sopsagetest.NewIdentity(t)
		dir := t.TempDir()
		sealer := sopsage.Sealer{
			Dir:             dir,
			Recipients:      []string{ageID.Recipient, fake.Recipient},
			PluginPaths:     pluginPaths,
			PluginIOTimeout: shortTimeout,
		}
		start := time.Now()
		if err := sealer.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err == nil {
			t.Fatal("seal with hung plugin recipient succeeded")
		}
		if elapsed := time.Since(start); elapsed > maxElapsed {
			t.Errorf("hung plugin seal took %s, want bounded by the configured PluginIOTimeout", elapsed)
		}
		if _, err := os.Lstat(filepath.Join(dir, secrets.Signer.FileName())); !os.IsNotExist(err) {
			t.Errorf("failed seal left a file behind: %v", err)
		}
	})

	t.Run("sealer existing file decrypt", func(t *testing.T) {
		pluginPaths := sopsagetest.FakePluginPaths(t, "tpm")
		path := filepath.Join(t.TempDir(), "tpm.identity")
		fake := sopsagetest.WriteFakePluginKeyslotFile(t, path, "tpm", sopsagetest.FakeModeHang, sopsagetest.FakeModeOK)
		ageID := sopsagetest.NewIdentity(t)
		dir := t.TempDir()
		base := sopsage.Sealer{Dir: dir, Recipients: []string{ageID.Recipient, fake.Recipient}, PluginPaths: pluginPaths}
		if err := base.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err != nil {
			t.Fatalf("seal base: %v", err)
		}
		before, err := os.ReadFile(filepath.Join(dir, secrets.Signer.FileName()))
		if err != nil {
			t.Fatal(err)
		}
		opts := sopsage.Options{PluginPaths: pluginPaths, PluginIOTimeout: shortTimeout}
		identity, _, err := sopsage.LoadPluginKeyslotFile(path, secrets.KeyslotTPM, opts)
		if err != nil {
			t.Fatalf("LoadPluginKeyslotFile hang identity: %v", err)
		}
		sealer := sopsage.Sealer{
			Dir:             dir,
			Recipients:      []string{ageID.Recipient, fake.Recipient},
			Identities:      []age.Identity{identity},
			PluginPaths:     pluginPaths,
			PluginIOTimeout: shortTimeout,
		}
		start := time.Now()
		if err := sealer.Set(secrets.Signer, "new_key", []byte(secondMarker)); err == nil {
			t.Fatal("update with hung plugin identity succeeded")
		}
		if elapsed := time.Since(start); elapsed > maxElapsed {
			t.Errorf("hung plugin seal update took %s, want bounded by the configured PluginIOTimeout", elapsed)
		}
		after, err := os.ReadFile(filepath.Join(dir, secrets.Signer.FileName()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Error("failed seal update changed the SOPS file")
		}
	})

	t.Run("rewrite recipient wrap", func(t *testing.T) {
		pluginPaths := sopsagetest.FakePluginPaths(t, "tpm")
		path := filepath.Join(t.TempDir(), "tpm.identity")
		fake := sopsagetest.WriteFakePluginKeyslotFile(t, path, "tpm", sopsagetest.FakeModeOK, sopsagetest.FakeModeHang)
		age1 := sopsagetest.NewIdentity(t)
		age2 := sopsagetest.NewIdentity(t)
		dir := t.TempDir()
		base := sopsage.Sealer{Dir: dir, Recipients: []string{age1.Recipient, age2.Recipient}}
		if err := base.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err != nil {
			t.Fatalf("seal base: %v", err)
		}
		before, err := os.ReadFile(filepath.Join(dir, secrets.Signer.FileName()))
		if err != nil {
			t.Fatal(err)
		}
		opts := sopsage.Options{PluginPaths: pluginPaths, PluginIOTimeout: shortTimeout}
		start := time.Now()
		err = sopsage.RewriteKeyslotSet(dir, secrets.Signer, age1.Identities, []string{age1.Recipient, age2.Recipient, fake.Recipient}, opts)
		if err == nil {
			t.Fatal("rewrite with hung plugin recipient succeeded")
		}
		if elapsed := time.Since(start); elapsed > maxElapsed {
			t.Errorf("hung plugin rewrite took %s, want bounded by the configured PluginIOTimeout", elapsed)
		}
		after, err := os.ReadFile(filepath.Join(dir, secrets.Signer.FileName()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Error("failed rewrite changed the SOPS file")
		}
	})
}

func TestS_161_PreflightKeyslotAndDistinctRecipients(t *testing.T) {
	ageID := sopsagetest.NewIdentity(t)
	sshID := sopsagetest.NewSSHIdentityFile(t, "ed25519")
	pluginPaths := sopsagetest.FakePluginPaths(t, "yubikey")
	pluginPath := filepath.Join(t.TempDir(), "yubikey.identity")
	fake := sopsagetest.WriteFakePluginKeyslotFile(t, pluginPath, "yubikey", sopsagetest.FakeModeOK, sopsagetest.FakeModeOK)
	opts := sopsage.Options{PluginPaths: pluginPaths}
	if got, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotAge}, ageID.Path, opts); err != nil || got != ageID.Recipient {
		t.Errorf("age preflight = %q err=%v, want %q", got, err, ageID.Recipient)
	}
	if got, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotSSH}, sshID.Path, opts); err != nil || got != sshID.Recipient {
		t.Errorf("ssh preflight = %q err=%v, want %q", got, err, sshID.Recipient)
	}
	if got, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, filepath.Join(t.TempDir(), "missing"), opts); err == nil {
		t.Errorf("missing plugin keyslot file preflight = %q, want error", got)
	}
	if got, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotYubiKey}, pluginPath, opts); err != nil || got != fake.Recipient {
		t.Errorf("plugin preflight = %q err=%v, want %q", got, err, fake.Recipient)
	}
	// Missing passphrase identity is allowed (init creates it later), while an
	// existing valid passphrase identity is checked without prompting.
	passPath := filepath.Join(t.TempDir(), "new-passphrase.age")
	if got, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotPassphrase}, passPath, opts); err != nil || got != "" {
		t.Errorf("missing passphrase preflight = %q err=%v, want empty+nil", got, err)
	}
	if _, err := sopsage.CreatePassphraseIdentityFile(passPath, []byte("passphrase-123")); err != nil {
		t.Fatal(err)
	}
	if got, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotPassphrase}, passPath, opts); err != nil || got != "" {
		t.Errorf("existing passphrase preflight = %q err=%v, want empty+nil", got, err)
	}
	if err := os.Chmod(passPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sopsage.PreflightKeyslot(secrets.KeyslotSpec{Kind: secrets.KeyslotPassphrase}, passPath, opts); !errors.Is(err, secrets.ErrIdentity) {
		t.Errorf("bad-mode passphrase preflight error = %v, want ErrIdentity", err)
	}
	if err := sopsage.ValidateDistinctKeyslotRecipients([]string{ageID.Recipient, sshID.Recipient}); err != nil {
		t.Errorf("distinct recipients refused: %v", err)
	}
	if err := sopsage.ValidateDistinctKeyslotRecipients([]string{ageID.Recipient, ageID.Recipient}); !errors.Is(err, secrets.ErrFormat) {
		t.Errorf("duplicate recipients error = %v, want ErrFormat", err)
	}
	// Explicit age+SSH is accepted (lenient boot-kind rule), matching legacy
	// age key-file flows and the documented two-keyslot rule.
	if err := sopsage.ValidateKeyslotSet([]string{ageID.Recipient, sshID.Recipient}); err != nil {
		t.Errorf("age+ssh keyslot set refused: %v", err)
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestS_148_A2_RewriteEditRotateRules(t *testing.T) {
	age1 := sopsagetest.NewIdentity(t)
	age2 := sopsagetest.NewIdentity(t)
	sshID := sopsagetest.NewSSHIdentityFile(t, "ed25519")
	opts := sopsage.Options{}
	dir := t.TempDir()
	sealer := sopsage.Sealer{Dir: dir, Recipients: []string{age1.Recipient, age2.Recipient}}
	if err := sealer.Replace(secrets.Signer, map[string][]byte{secrets.AppPrivateKey: []byte(marker)}); err != nil {
		t.Fatalf("seal base: %v", err)
	}
	path := filepath.Join(dir, secrets.Signer.FileName())

	// Add a keyslot preserves existing keyslots and values.
	recipients, err := sopsage.Recipients(dir, secrets.Signer)
	if err != nil {
		t.Fatal(err)
	}
	newRecipients := append(append([]string(nil), recipients...), sshID.Recipient)
	if err := sopsage.ValidateKeyslotSet(newRecipients); err != nil {
		t.Fatalf("ValidateKeyslotSet: %v", err)
	}
	if err := sopsage.RewriteKeyslotSet(dir, secrets.Signer, age1.Identities, newRecipients, opts); err != nil {
		t.Fatalf("RewriteKeyslotSet add: %v", err)
	}
	gotRecipients, err := sopsage.Recipients(dir, secrets.Signer)
	if err != nil || len(gotRecipients) != 3 {
		t.Fatalf("recipients after add = %v err=%v, want 3", gotRecipients, err)
	}
	for _, ids := range [][]age.Identity{age1.Identities, age2.Identities, sshID.Identities} {
		bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, ids, opts)
		if err != nil {
			t.Fatalf("load after add: %v", err)
		}
		val, _ := bundle.Bytes(secrets.AppPrivateKey)
		if string(val) != marker {
			t.Errorf("value after add = %q", val)
		}
		bundle.Destroy()
	}

	// Wrong unlock refuses without touching the file.
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wrong := sopsagetest.NewIdentity(t)
	if err := sopsage.RewriteKeyslotSet(dir, secrets.Signer, wrong.Identities, newRecipients, opts); !errors.Is(err, secrets.ErrDecrypt) {
		t.Errorf("wrong unlock rewrite error = %v, want ErrDecrypt", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("wrong unlock changed the SOPS file")
	}
	called := false
	if err := sopsage.Edit(dir, secrets.Signer, wrong.Identities, opts, func(_ []string, _ map[string][]byte) error {
		called = true
		return nil
	}); !errors.Is(err, secrets.ErrDecrypt) || called {
		t.Errorf("wrong unlock edit err=%v called=%v, want ErrDecrypt without callback", err, called)
	}
	if after2, _ := os.ReadFile(path); !bytes.Equal(before, after2) {
		t.Error("wrong unlock edit changed the SOPS file")
	}

	// Edit updates a value and clears the callback value buffers.
	var held []byte
	if err := sopsage.Edit(dir, secrets.Signer, age1.Identities, opts, func(recips []string, values map[string][]byte) error {
		if len(recips) != 3 {
			t.Errorf("edit recipients = %v, want 3", recips)
		}
		values["new_key"] = []byte(secondMarker)
		held = values["new_key"]
		return nil
	}); err != nil {
		t.Fatalf("Edit: %v", err)
	}
	for i, b := range held {
		if b != 0 {
			t.Fatalf("callback value byte %d not cleared after Edit: %v", i, held)
		}
	}
	bundle, err := sopsage.LoadWithOptions(dir, secrets.Signer, age2.Identities, opts)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := bundle.Bytes(secrets.AppPrivateKey); string(v) != marker {
		t.Errorf("edit dropped existing value: %q", v)
	}
	if v, _ := bundle.Bytes("new_key"); string(v) != secondMarker {
		t.Errorf("edit new value = %q", v)
	}
	bundle.Destroy()
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("edited file mode = %v err=%v, want 0600", info, err)
	}

	// Rotate uses a fresh data key and fresh leaf ciphertexts, keeping values.
	beforeRotate, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recipients, _ = sopsage.Recipients(dir, secrets.Signer)
	if err := sopsage.RewriteKeyslotSet(dir, secrets.Signer, age2.Identities, recipients, opts); err != nil {
		t.Fatalf("rotate rewrite: %v", err)
	}
	afterRotate, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(beforeRotate, afterRotate) {
		t.Error("rotate did not rewrite the SOPS file")
	}
	bundle, err = sopsage.LoadWithOptions(dir, secrets.Signer, age1.Identities, opts)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := bundle.Bytes(secrets.AppPrivateKey); string(v) != marker {
		t.Errorf("rotated value = %q", v)
	}
	bundle.Destroy()
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("rotated file mode = %v err=%v, want 0600", info, err)
	}

	// Two-keyslot rule refusals.
	if err := sopsage.ValidateKeyslotSet([]string{age1.Recipient}); !errors.Is(err, secrets.ErrFormat) {
		t.Errorf("single keyslot error = %v, want ErrFormat", err)
	}
	if err := sopsage.ValidateKeyslotSet([]string{age1.Recipient, age1.Recipient}); !errors.Is(err, secrets.ErrFormat) {
		t.Errorf("duplicate keyslot error = %v, want ErrFormat", err)
	}
	if err := sopsage.ValidateKeyslotSet([]string{age1.Recipient, age2.Recipient, sshID.Recipient}); err != nil {
		t.Errorf("valid keyslot set refused: %v", err)
	}

	// Passphrase keyslot creation and cleanup behavior.
	passPath := filepath.Join(t.TempDir(), "new-passphrase.age")
	spec := secrets.KeyslotSpec{Kind: secrets.KeyslotPassphrase, Path: passPath}
	passPrompt := func(_ string) ([]byte, error) { return []byte("passphrase-123"), nil }
	recipient, cleanup, err := sopsage.KeyslotRecipient(spec, passPath, opts, passPrompt)
	if err != nil || recipient == "" {
		t.Fatalf("KeyslotRecipient passphrase: recipient=%q err=%v", recipient, err)
	}
	info, err = os.Lstat(passPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("passphrase file mode = %v err=%v, want 0600", info, err)
	}
	if data, err := os.ReadFile(passPath); err != nil || bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		t.Errorf("passphrase identity file is not encrypted")
	}
	cleanup()
	if _, err := os.Lstat(passPath); !os.IsNotExist(err) {
		t.Errorf("passphrase cleanup did not remove created file: %v", err)
	}
	// Mismatched confirmation refuses without leaving a file.
	mismatch := func(prompt string) ([]byte, error) {
		if strings.Contains(prompt, "Confirm") {
			return []byte("different"), nil
		}
		return []byte("first"), nil
	}
	if _, _, err := sopsage.KeyslotRecipient(spec, passPath, opts, mismatch); err == nil {
		t.Error("mismatched passphrase confirmation succeeded")
	}
	if _, err := os.Lstat(passPath); !os.IsNotExist(err) {
		t.Errorf("mismatched passphrase left a file: %v", err)
	}
	// Cleanup only removes the exact identity file this call created.
	if _, cleanup, err = sopsage.KeyslotRecipient(spec, passPath, opts, passPrompt); err != nil {
		t.Fatalf("KeyslotRecipient replacement setup: %v", err)
	}
	const replacement = "replacement-operator-file"
	replacementTmp := filepath.Join(filepath.Dir(passPath), ".replacement.tmp")
	if err := os.WriteFile(replacementTmp, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacementTmp, passPath); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if got, err := os.ReadFile(passPath); err != nil || string(got) != replacement {
		t.Errorf("cleanup removed or changed a replaced passphrase path: got=%q err=%v", got, err)
	}
	if err := os.Remove(passPath); err != nil {
		t.Fatal(err)
	}
	// Wrong passphrase fails closed.
	if _, err := sopsage.CreatePassphraseIdentityFile(passPath, []byte("right-pass")); err != nil {
		t.Fatal(err)
	}
	if _, err := sopsage.LoadPassphraseIdentityFile(passPath, func() ([]byte, error) {
		return []byte("wrong-pass"), nil
	}); !errors.Is(err, secrets.ErrDecrypt) {
		t.Errorf("wrong passphrase error = %v, want ErrDecrypt", err)
	}
}
