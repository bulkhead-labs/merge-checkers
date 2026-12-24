package sopsagetest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

// Fake plugin behavior modes encoded in the first byte of the plugin identity
// or recipient payload. Tests use these to exercise fail-closed paths without
// any production seam.
const (
	FakeModeOK       byte = 0
	FakeModeDeny     byte = 1
	FakeModeCrash    byte = 2
	FakeModeConfirm  byte = 3
	FakeModeHang     byte = 4
	FakeModeHugeBody byte = 5
)

// HandleFakePluginArgs re-executes the current test binary as a fake age
// plugin when the age plugin client invokes it with --age-plugin=STATE. It
// must be called first in TestMain. It is never linked into cmd/mc.
func HandleFakePluginArgs() {
	protocol := ""
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "--age-plugin=") {
			protocol = strings.TrimPrefix(arg, "--age-plugin=")
		}
	}
	if protocol == "" {
		return
	}
	base := filepath.Base(os.Args[0])
	if !strings.HasPrefix(base, "age-plugin-") {
		os.Exit(4)
	}
	name := strings.TrimPrefix(base, "age-plugin-")
	p, err := plugin.New(name)
	if err != nil {
		os.Exit(4)
	}
	p.HandleRecipient(func(data []byte) (age.Recipient, error) {
		return newFakeRecipient(name, p, data)
	})
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		return newFakeIdentity(name, p, data)
	})
	os.Exit(p.Main())
}

type fakeKeyMaterial struct {
	name string
	mode byte
	key  []byte
	p    *plugin.Plugin
}

func parseFakeMaterial(name string, p *plugin.Plugin, data []byte) (*fakeKeyMaterial, error) {
	if len(data) != 32 {
		return nil, errors.New("fake plugin payload has the wrong length")
	}
	sum := sha256.Sum256(data[1:])
	return &fakeKeyMaterial{name: name, mode: data[0], key: sum[:], p: p}, nil
}

func (m *fakeKeyMaterial) checkTouch() error {
	switch m.mode {
	case FakeModeOK:
		return nil
	case FakeModeDeny:
		return errors.New("touch denied")
	case FakeModeCrash:
		os.Exit(7)
		return errors.New("unreachable")
	case FakeModeConfirm:
		ok, err := m.p.Confirm("touch the "+m.name+" key", "touch", "cancel")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("touch declined")
		}
		return nil
	case FakeModeHang:
		time.Sleep(time.Hour)
		return errors.New("hung plugin woke")
	default:
		return fmt.Errorf("unknown fake plugin mode %d", m.mode)
	}
}

type fakeRecipient struct {
	m *fakeKeyMaterial
}

func newFakeRecipient(name string, p *plugin.Plugin, data []byte) (age.Recipient, error) {
	m, err := parseFakeMaterial(name, p, data)
	if err != nil {
		return nil, err
	}
	return &fakeRecipient{m: m}, nil
}

func (r *fakeRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	if r.m.mode == FakeModeHugeBody {
		return []*age.Stanza{{Type: "fake-" + r.m.name, Body: bytes.Repeat([]byte("x"), 128<<10)}}, nil
	}
	if err := r.m.checkTouch(); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(r.m.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	body := gcm.Seal(nonce, nonce, fileKey, []byte("fake-"+r.m.name))
	return []*age.Stanza{{Type: "fake-" + r.m.name, Body: body}}, nil
}

type fakeIdentity struct {
	m *fakeKeyMaterial
}

func newFakeIdentity(name string, p *plugin.Plugin, data []byte) (age.Identity, error) {
	m, err := parseFakeMaterial(name, p, data)
	if err != nil {
		return nil, err
	}
	return &fakeIdentity{m: m}, nil
}

func (i *fakeIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	matched := false
	for _, st := range stanzas {
		if st.Type != "fake-"+i.m.name {
			continue
		}
		matched = true
		if err := i.m.checkTouch(); err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(i.m.key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		if len(st.Body) < gcm.NonceSize() {
			continue
		}
		nonce := st.Body[:gcm.NonceSize()]
		ct := st.Body[gcm.NonceSize():]
		fileKey, err := gcm.Open(nil, nonce, ct, []byte("fake-"+i.m.name))
		if err != nil {
			continue
		}
		return fileKey, nil
	}
	if matched {
		return nil, age.ErrIncorrectIdentity
	}
	return nil, age.ErrIncorrectIdentity
}

// FakePluginKeyslot describes one test-only fake age plugin keyslot.
type FakePluginKeyslot struct {
	Kind       string
	Identity   string
	Recipient  string
	Path       string
	Executable string
}

// EncodeFakePluginKeyslot returns a fake plugin identity and recipient for
// kind ("tpm" or "yubikey") with the given touch behavior modes.
func EncodeFakePluginKeyslot(kind string, identityMode, recipientMode byte) (identity, recipient string, err error) {
	seed := make([]byte, 31)
	if _, err := rand.Read(seed); err != nil {
		return "", "", err
	}
	idData := make([]byte, 0, 32)
	idData = append(idData, identityMode)
	idData = append(idData, seed...)
	recData := make([]byte, 0, 32)
	recData = append(recData, recipientMode)
	recData = append(recData, seed...)
	identity = plugin.EncodeIdentity(kind, idData)
	recipient = plugin.EncodeRecipient(kind, recData)
	if identity == "" || recipient == "" {
		return "", "", errors.New("fake plugin encoding failed")
	}
	return identity, recipient, nil
}

// WriteFakePluginKeyslotFile writes an identity+recipient keyslot file (mode
// 0600) at path. Both lines must be present for sealing and unlocking.
func WriteFakePluginKeyslotFile(t testing.TB, path, kind string, identityMode, recipientMode byte) FakePluginKeyslot {
	t.Helper()
	identity, recipient, err := EncodeFakePluginKeyslot(kind, identityMode, recipientMode)
	if err != nil {
		t.Fatalf("EncodeFakePluginKeyslot: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir keyslot dir: %v", err)
	}
	content := []byte(identity + "\n" + recipient + "\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write fake plugin keyslot: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod fake plugin keyslot: %v", err)
	}
	return FakePluginKeyslot{Kind: kind, Identity: identity, Recipient: recipient, Path: path}
}

// FakePluginExecutable makes a copy of the current test binary named
// age-plugin-<kind> so the fake plugin speaks the real age plugin protocol
// when the production plugin client executes it.
func FakePluginExecutable(t testing.TB, kind string) string {
	t.Helper()
	dir := t.TempDir()
	dest := filepath.Join(dir, "age-plugin-"+kind)
	srcPath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if err := os.Link(srcPath, dest); err == nil {
		if err := os.Chmod(dest, 0o755); err != nil {
			t.Fatalf("chmod fake plugin binary: %v", err)
		}
		return dest
	}
	src, err := os.Open(srcPath)
	if err != nil {
		t.Fatalf("open test binary: %v", err)
	}
	defer src.Close()
	dst, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatalf("create fake plugin binary: %v", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		t.Fatalf("copy fake plugin binary: %v", err)
	}
	if err := dst.Chmod(0o755); err != nil {
		_ = dst.Close()
		t.Fatalf("chmod fake plugin binary: %v", err)
	}
	if err := dst.Close(); err != nil {
		t.Fatalf("close fake plugin binary: %v", err)
	}
	return dest
}

// FakePluginPaths returns the pinned allowlist for the requested fake plugin
// kinds, each pointing at a re-exec copy of the test binary.
func FakePluginPaths(t testing.TB, kinds ...string) map[string]string {
	t.Helper()
	out := make(map[string]string, len(kinds))
	for _, kind := range kinds {
		out[kind] = FakePluginExecutable(t, kind)
	}
	return out
}
