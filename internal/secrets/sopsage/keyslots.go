package sopsage

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	soverage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/stores/yaml"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

const maxKeyslotFileSize = 64 << 10

// Options configures plugin keyslot execution. PluginPaths is an explicit
// allowlist mapping "tpm" and/or "yubikey" to absolute, pinned executable
// paths. No PATH lookup, shell or environment fallback is used.
// PluginIOTimeout bounds each plugin protocol read/write; zero uses the
// generous interactive default (120s) so hardware touch waits can finish,
// while a hung plugin still fails closed.
type Options struct {
	PluginPaths     map[string]string
	UI              *PluginUI
	PluginIOTimeout time.Duration
}

type recipientKind int

const (
	recipientX25519 recipientKind = iota
	recipientSSH
	recipientPlugin
)

type parsedKeyslotRecipient struct {
	kind      recipientKind
	plugin    string
	canonical string
}

func parseKeyslotRecipient(text string) (parsedKeyslotRecipient, error) {
	if text == "" || text != strings.TrimSpace(text) || !utf8.ValidString(text) {
		return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
	}
	switch {
	case strings.HasPrefix(text, "ssh-"):
		rec, err := agessh.ParseRecipient(text)
		if err != nil {
			return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
		}
		var canonical string
		switch v := rec.(type) {
		case *agessh.RSARecipient:
			canonical = v.String()
		case *agessh.Ed25519Recipient:
			canonical = v.String()
		default:
			return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
		}
		return parsedKeyslotRecipient{kind: recipientSSH, canonical: canonical}, nil
	case strings.HasPrefix(text, "age1pq1"):
		return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
	case strings.HasPrefix(text, "age1"):
		if strings.Count(text, "1") > 1 {
			name, err := parsePluginRecipientText(text)
			if err != nil {
				return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
			}
			return parsedKeyslotRecipient{kind: recipientPlugin, plugin: name, canonical: text}, nil
		}
		rec, err := age.ParseX25519Recipient(text)
		if err != nil {
			return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
		}
		return parsedKeyslotRecipient{kind: recipientX25519, canonical: rec.String()}, nil
	default:
		return parsedKeyslotRecipient{}, fmt.Errorf("secrets: recipient: %w", secrets.ErrFormat)
	}
}

func validateKeyslotRecipient(text string) error {
	_, err := parseKeyslotRecipient(text)
	return err
}

// ValidateKeyslotSet enforces the two-keyslot rule: at least two distinct
// keyslots, at most one TPM keyslot and at least one recovery keyslot (age,
// SSH, passphrase or YubiKey; TPM is bound to the machine and cannot recover).
// It deliberately does not require a specific boot kind such as TPM or
// passphrase: the defaults always choose TPM or passphrase boot, while
// explicit sets may pair any supported kinds (including the legacy age
// key-file + SSH recovery or age + age shorthand) as long as the two-keyslot
// rule holds.
func ValidateKeyslotSet(recipients []string) error {
	if len(recipients) < 2 {
		return fmt.Errorf("secrets: keyslot set requires at least two keyslots (boot and recovery): %w", secrets.ErrFormat)
	}
	seen := make(map[string]bool, len(recipients))
	tpm := 0
	recovery := false
	for _, r := range recipients {
		parsed, err := parseKeyslotRecipient(r)
		if err != nil {
			return fmt.Errorf("secrets: keyslot set: %w", secrets.ErrFormat)
		}
		if seen[parsed.canonical] {
			return fmt.Errorf("secrets: keyslot set has a duplicate keyslot: %w", secrets.ErrFormat)
		}
		seen[parsed.canonical] = true
		if parsed.kind == recipientPlugin && parsed.plugin == string(secrets.KeyslotTPM) {
			tpm++
		}
		if parsed.kind == recipientX25519 || parsed.kind == recipientSSH ||
			(parsed.kind == recipientPlugin && parsed.plugin == string(secrets.KeyslotYubiKey)) {
			recovery = true
		}
	}
	if tpm > 1 {
		return fmt.Errorf("secrets: keyslot set has more than one TPM keyslot: %w", secrets.ErrFormat)
	}
	if !recovery {
		return fmt.Errorf("secrets: keyslot set requires a recovery keyslot: %w", secrets.ErrFormat)
	}
	return nil
}

// ValidateDistinctKeyslotRecipients checks that every recipient parses and no
// two canonical recipients are equal. It does not enforce a minimum count or
// recovery/TPM rules, so callers can reject duplicate keyslots early when only
// some keyslot recipients are known yet (for example an existing passphrase
// identity that needs an interactive prompt to decrypt).
func ValidateDistinctKeyslotRecipients(recipients []string) error {
	seen := make(map[string]bool, len(recipients))
	for _, r := range recipients {
		parsed, err := parseKeyslotRecipient(r)
		if err != nil {
			return fmt.Errorf("secrets: keyslot set: %w", secrets.ErrFormat)
		}
		if seen[parsed.canonical] {
			return fmt.Errorf("secrets: keyslot set has a duplicate keyslot: %w", secrets.ErrFormat)
		}
		seen[parsed.canonical] = true
	}
	return nil
}

func readPrivateFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("secrets: keyslot file missing: %w", secrets.ErrIdentity)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secrets: keyslot file type: %w", secrets.ErrIdentity)
	}
	if info.Size() <= 0 || info.Size() > max {
		return nil, fmt.Errorf("secrets: keyslot file size: %w", secrets.ErrIdentity)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secrets: keyslot file permissions: %w", secrets.ErrIdentity)
	}
	if err := checkKeyslotOwner(info); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("secrets: keyslot file open: %w", secrets.ErrIdentity)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("secrets: keyslot file changed: %w", secrets.ErrIdentity)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) == 0 || int64(len(data)) > max {
		return nil, fmt.Errorf("secrets: keyslot file read: %w", secrets.ErrIdentity)
	}
	return data, nil
}

func checkKeyslotOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("secrets: keyslot file owner: %w", secrets.ErrIdentity)
	}
	return nil
}

// LoadSSHIdentityFile loads an unencrypted SSH ed25519 or RSA private key file
// and returns its identity plus the corresponding ssh- recipient.
func LoadSSHIdentityFile(path string) ([]age.Identity, string, error) {
	data, err := readPrivateFile(path, maxKeyslotFileSize)
	if err != nil {
		return nil, "", err
	}
	defer clear(data)
	parsed, err := agessh.ParseIdentity(data)
	if err != nil {
		return nil, "", fmt.Errorf("secrets: ssh identity: %w", secrets.ErrIdentity)
	}
	var recipient string
	switch id := parsed.(type) {
	case *agessh.Ed25519Identity:
		recipient = id.Recipient().String()
	case *agessh.RSAIdentity:
		recipient = id.Recipient().String()
	default:
		return nil, "", fmt.Errorf("secrets: ssh identity type: %w", secrets.ErrIdentity)
	}
	if _, err := parseKeyslotRecipient(recipient); err != nil {
		return nil, "", fmt.Errorf("secrets: ssh recipient: %w", secrets.ErrIdentity)
	}
	return []age.Identity{parsed}, recipient, nil
}

// LoadPluginKeyslotFile reads a plugin keyslot file. The file holds a private
// plugin identity line (AGE-PLUGIN-<KIND>-1...) for unlocking and/or a public
// recipient line (age1<kind>1...) for sealing. Both kinds are checked against
// the keyslot kind and the plugin allowlist.
func LoadPluginKeyslotFile(path string, kind secrets.KeyslotKind, opts Options) (identity *pluginIdentity, recipient string, err error) {
	if kind != secrets.KeyslotTPM && kind != secrets.KeyslotYubiKey {
		return nil, "", fmt.Errorf("secrets: plugin keyslot kind: %w", secrets.ErrIdentity)
	}
	if _, err := pluginExecutable(string(kind), opts.PluginPaths); err != nil {
		return nil, "", err
	}
	data, err := readPrivateFile(path, maxKeyslotFileSize)
	if err != nil {
		return nil, "", err
	}
	defer clear(data)
	if !utf8.Valid(data) {
		return nil, "", fmt.Errorf("secrets: plugin keyslot file: %w", secrets.ErrIdentity)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 1024), maxKeyslotFileSize)
	var identityLine, recipientLine string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "AGE-PLUGIN-"):
			if identityLine != "" {
				return nil, "", fmt.Errorf("secrets: plugin keyslot has duplicate identity: %w", secrets.ErrIdentity)
			}
			name, parseErr := parsePluginIdentityText(line)
			if parseErr != nil || name != string(kind) {
				return nil, "", fmt.Errorf("secrets: plugin keyslot identity: %w", secrets.ErrIdentity)
			}
			identityLine = line
		case strings.HasPrefix(line, "age1"):
			if recipientLine != "" {
				return nil, "", fmt.Errorf("secrets: plugin keyslot has duplicate recipient: %w", secrets.ErrIdentity)
			}
			name, parseErr := parsePluginRecipientText(line)
			if parseErr != nil || name != string(kind) {
				return nil, "", fmt.Errorf("secrets: plugin keyslot recipient: %w", secrets.ErrIdentity)
			}
			recipientLine = line
		default:
			return nil, "", fmt.Errorf("secrets: plugin keyslot file: %w", secrets.ErrIdentity)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "", fmt.Errorf("secrets: plugin keyslot file: %w", secrets.ErrIdentity)
	}
	if identityLine == "" && recipientLine == "" {
		return nil, "", fmt.Errorf("secrets: plugin keyslot file is empty: %w", secrets.ErrIdentity)
	}
	if identityLine != "" {
		identity = &pluginIdentity{
			name:     string(kind),
			encoding: identityLine,
			paths:    clonePluginPaths(opts.PluginPaths),
			ui:       opts.UI,
			timeout:  opts.PluginIOTimeout,
		}
	}
	return identity, recipientLine, nil
}

// CreatePassphraseIdentityFile generates a fresh X25519 identity, encrypts it
// to passphrase with standard age scrypt and writes the armored result
// create-only with mode 0600. The identity itself is never written in the
// clear.
func CreatePassphraseIdentityFile(path string, passphrase []byte) (recipient string, err error) {
	if path == "" {
		return "", fmt.Errorf("secrets: passphrase identity path: %w", secrets.ErrIdentity)
	}
	if len(passphrase) == 0 {
		return "", fmt.Errorf("secrets: passphrase is empty: %w", secrets.ErrIdentity)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", fmt.Errorf("secrets: generate identity: %w", err)
	}
	line := []byte(id.String() + "\n")
	defer clear(line)
	rec, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		return "", fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, rec)
	if err != nil {
		return "", fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	if _, err := w.Write(line); err != nil {
		return "", fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	if err := aw.Close(); err != nil {
		return "", fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	out := buf.Bytes()
	defer clear(out)
	parent := filepath.Dir(path)
	created, err := writeAtomic(parent, filepath.Base(path), out, false)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("secrets: passphrase identity exists: %w", fs.ErrExist)
		}
		return "", fmt.Errorf("secrets: write passphrase identity: %w", secrets.ErrIdentity)
	}
	_ = created
	return id.Recipient().String(), nil
}

// LoadPassphraseIdentityFile decrypts a standard age scrypt-encrypted X25519
// identity file using the passphrase returned by prompt and returns the
// identity. The file must be a private regular file.
func LoadPassphraseIdentityFile(path string, prompt func() ([]byte, error)) (*age.X25519Identity, error) {
	if prompt == nil {
		return nil, fmt.Errorf("secrets: passphrase prompt unavailable: %w", secrets.ErrIdentity)
	}
	data, err := readPrivateFile(path, maxKeyslotFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var src io.Reader = bytes.NewReader(data)
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte(armor.Header)) {
		src = armor.NewReader(bytes.NewReader(data))
	}
	pass, err := prompt()
	if err != nil || len(pass) == 0 {
		clear(pass)
		return nil, fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	scryptID, err := age.NewScryptIdentity(string(pass))
	clear(pass)
	if err != nil {
		return nil, fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	r, err := age.Decrypt(src, scryptID)
	if err != nil {
		return nil, fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrDecrypt)
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxKeyslotFileSize+1))
	if err != nil || len(plain) == 0 || len(plain) > maxKeyslotFileSize {
		clear(plain)
		return nil, fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	defer clear(plain)
	ids, err := age.ParseIdentities(bytes.NewReader(plain))
	if err != nil || len(ids) != 1 {
		return nil, fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
	}
	id, ok := ids[0].(*age.X25519Identity)
	if !ok {
		return nil, fmt.Errorf("secrets: passphrase identity type: %w", secrets.ErrIdentity)
	}
	return id, nil
}

func x25519RecipientFromIdentities(ids []age.Identity) (string, error) {
	for _, id := range ids {
		if x, ok := id.(*age.X25519Identity); ok {
			return x.Recipient().String(), nil
		}
	}
	return "", fmt.Errorf("secrets: identity file has no X25519 identity: %w", secrets.ErrIdentity)
}

// UnlockKeyslot loads the identity for spec at its resolved path. Passphrase
// kinds prompt through prompt; plugin kinds use opts and the pinned allowlist.
func UnlockKeyslot(spec secrets.KeyslotSpec, path string, opts Options, prompt func(prompt string) ([]byte, error)) ([]age.Identity, error) {
	if !spec.Kind.Valid() || path == "" {
		return nil, fmt.Errorf("secrets: keyslot spec: %w", secrets.ErrIdentity)
	}
	switch spec.Kind {
	case secrets.KeyslotAge:
		return secrets.LoadIdentityFile(path)
	case secrets.KeyslotSSH:
		ids, _, err := LoadSSHIdentityFile(path)
		return ids, err
	case secrets.KeyslotPassphrase:
		if prompt == nil {
			return nil, fmt.Errorf("secrets: passphrase prompt unavailable: %w", secrets.ErrIdentity)
		}
		id, err := LoadPassphraseIdentityFile(path, func() ([]byte, error) {
			return prompt(fmt.Sprintf("Passphrase for %s: ", path))
		})
		if err != nil {
			return nil, err
		}
		return []age.Identity{id}, nil
	case secrets.KeyslotTPM, secrets.KeyslotYubiKey:
		identity, _, err := LoadPluginKeyslotFile(path, spec.Kind, opts)
		if err != nil {
			return nil, err
		}
		if identity == nil {
			return nil, fmt.Errorf("secrets: plugin keyslot identity missing: %w", secrets.ErrIdentity)
		}
		return []age.Identity{identity}, nil
	default:
		return nil, fmt.Errorf("secrets: keyslot kind: %w", secrets.ErrIdentity)
	}
}

// KeyslotRecipient resolves the public recipient for spec at path. For a
// missing passphrase identity file it prompts twice and creates the standard
// age scrypt-encrypted identity file, returning a cleanup that removes that
// new file if a later step fails. prompt is used for passphrase prompts
// (the CLI reads them from the terminal).
func KeyslotRecipient(spec secrets.KeyslotSpec, path string, opts Options, prompt func(prompt string) ([]byte, error)) (recipient string, cleanup func(), err error) {
	noop := func() {}
	if !spec.Kind.Valid() || path == "" {
		return "", noop, fmt.Errorf("secrets: keyslot spec: %w", secrets.ErrIdentity)
	}
	switch spec.Kind {
	case secrets.KeyslotAge:
		ids, err := secrets.LoadIdentityFile(path)
		if err != nil {
			return "", noop, err
		}
		r, err := x25519RecipientFromIdentities(ids)
		return r, noop, err
	case secrets.KeyslotSSH:
		_, r, err := LoadSSHIdentityFile(path)
		return r, noop, err
	case secrets.KeyslotPassphrase:
		if prompt == nil {
			return "", noop, fmt.Errorf("secrets: passphrase prompt unavailable: %w", secrets.ErrIdentity)
		}
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			first, err := prompt(fmt.Sprintf("New passphrase for %s: ", path))
			if err != nil || len(first) == 0 {
				clear(first)
				return "", noop, fmt.Errorf("secrets: passphrase prompt: %w", secrets.ErrIdentity)
			}
			second, err := prompt(fmt.Sprintf("Confirm passphrase for %s: ", path))
			if err != nil {
				clear(first)
				clear(second)
				return "", noop, fmt.Errorf("secrets: passphrase prompt: %w", secrets.ErrIdentity)
			}
			match := len(first) == len(second) && subtle.ConstantTimeCompare(first, second) == 1
			clear(second)
			if !match {
				clear(first)
				return "", noop, fmt.Errorf("secrets: passphrases do not match: %w", secrets.ErrIdentity)
			}
			recipient, err = CreatePassphraseIdentityFile(path, first)
			clear(first)
			if err != nil {
				return "", noop, err
			}
			createdInfo, statErr := os.Lstat(path)
			cleanup := func() {
				if statErr != nil || createdInfo == nil || createdInfo.Mode()&os.ModeSymlink != 0 || !createdInfo.Mode().IsRegular() {
					return
				}
				// Only unlink the exact file this call created; never a
				// pre-existing or concurrently replaced path.
				cur, curErr := os.Lstat(path)
				if curErr != nil || cur.Mode()&os.ModeSymlink != 0 || !cur.Mode().IsRegular() || !os.SameFile(createdInfo, cur) {
					return
				}
				_ = os.Remove(path)
			}
			return recipient, cleanup, nil
		} else if statErr != nil {
			return "", noop, fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
		}
		id, err := LoadPassphraseIdentityFile(path, func() ([]byte, error) {
			return prompt(fmt.Sprintf("Passphrase for %s: ", path))
		})
		if err != nil {
			return "", noop, err
		}
		return id.Recipient().String(), noop, nil
	case secrets.KeyslotTPM, secrets.KeyslotYubiKey:
		_, r, err := LoadPluginKeyslotFile(path, spec.Kind, opts)
		if err != nil {
			return "", noop, err
		}
		if r == "" {
			return "", noop, fmt.Errorf("secrets: plugin keyslot recipient missing: %w", secrets.ErrIdentity)
		}
		return r, noop, nil
	default:
		return "", noop, fmt.Errorf("secrets: keyslot kind: %w", secrets.ErrIdentity)
	}
}

// PreflightKeyslot validates a keyslot spec non-interactively before prompts,
// network flows or writes: it checks the key file type, permissions, owner and
// contents and the plugin allowlist/executable, and returns the public
// recipient when it can be computed without a prompt. For a passphrase spec it
// validates an existing identity file without decrypting it (missing is
// allowed because init creates it later) and returns an empty recipient. It
// never runs a plugin, prompts or writes.
func PreflightKeyslot(spec secrets.KeyslotSpec, path string, opts Options) (recipient string, err error) {
	if !spec.Kind.Valid() || path == "" {
		return "", fmt.Errorf("secrets: keyslot spec: %w", secrets.ErrIdentity)
	}
	switch spec.Kind {
	case secrets.KeyslotAge:
		ids, err := secrets.LoadIdentityFile(path)
		if err != nil {
			return "", err
		}
		return x25519RecipientFromIdentities(ids)
	case secrets.KeyslotSSH:
		_, r, err := LoadSSHIdentityFile(path)
		return r, err
	case secrets.KeyslotPassphrase:
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return "", nil
		} else if statErr != nil {
			return "", fmt.Errorf("secrets: passphrase identity: %w", secrets.ErrIdentity)
		}
		data, err := readPrivateFile(path, maxKeyslotFileSize)
		if err != nil {
			return "", err
		}
		clear(data)
		return "", nil
	case secrets.KeyslotTPM, secrets.KeyslotYubiKey:
		_, r, err := LoadPluginKeyslotFile(path, spec.Kind, opts)
		if err != nil {
			return "", err
		}
		if r == "" {
			return "", fmt.Errorf("secrets: plugin keyslot recipient missing: %w", secrets.ErrIdentity)
		}
		return r, nil
	default:
		return "", fmt.Errorf("secrets: keyslot kind: %w", secrets.ErrIdentity)
	}
}

// Recipients reads and validates svc's SOPS metadata and returns its keyslot
// recipients without decrypting any value.
func Recipients(dir string, svc secrets.Service) ([]string, error) {
	if !svc.Valid() {
		return nil, fmt.Errorf("secrets: invalid service: %w", secrets.ErrFormat)
	}
	path := filepath.Join(dir, svc.FileName())
	data, err := readRegularLimited(path, maxSecretFileSize)
	if err != nil {
		if errors.Is(err, errFileMissing) {
			return nil, fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrNotFound)
		}
		return nil, fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrFormat)
	}
	defer clear(data)
	return recipientsFromData(svc, path, data)
}

func recipientsFromData(svc secrets.Service, path string, data []byte) ([]string, error) {
	store := yaml.NewStore(&config.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(data)
	if err != nil {
		return nil, formatError(svc, path)
	}
	if err := validateRawMetadata(data); err != nil {
		return nil, formatError(svc, path)
	}
	if err := validateTree(&tree); err != nil {
		return nil, formatError(svc, path)
	}
	group := tree.Metadata.KeyGroups[0]
	out := make([]string, 0, len(group))
	for _, k := range group {
		amk, ok := k.(*soverage.MasterKey)
		if !ok || amk == nil {
			return nil, formatError(svc, path)
		}
		out = append(out, amk.Recipient)
	}
	return out, nil
}

// RewriteKeyslotSet decrypts svc's existing file with unlockIDs and re-seals
// its values under recipients with a fresh data key. The caller enforces the
// two-keyslot rule with ValidateKeyslotSet.
func RewriteKeyslotSet(dir string, svc secrets.Service, unlockIDs []age.Identity, recipients []string, opts Options) error {
	if !svc.Valid() {
		return fmt.Errorf("secrets: invalid service: %w", secrets.ErrFormat)
	}
	if len(unlockIDs) == 0 {
		return fmt.Errorf("secrets: %s: %w", svc, secrets.ErrIdentity)
	}
	parsed := make([]string, 0, len(recipients))
	for _, r := range recipients {
		if err := validateKeyslotRecipient(r); err != nil {
			return fmt.Errorf("secrets: %s: recipient: %w", svc, secrets.ErrFormat)
		}
		parsed = append(parsed, r)
	}
	path := filepath.Join(dir, svc.FileName())
	data, err := readRegularLimited(path, maxSecretFileSize)
	if err != nil {
		if errors.Is(err, errFileMissing) {
			return fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrNotFound)
		}
		return fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrFormat)
	}
	defer clear(data)
	values, err := decryptDataWithOptions(svc, path, data, unlockIDs, opts)
	if err != nil {
		return err
	}
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	sealer := Sealer{Dir: dir, Recipients: parsed, PluginPaths: opts.PluginPaths, UI: opts.UI, PluginIOTimeout: opts.PluginIOTimeout}
	if err := validateSealValues(svc, values); err != nil {
		return err
	}
	final := make(map[string]string, len(values))
	for k, v := range values {
		final[k] = string(v)
	}
	_, err = sealer.encryptAndWrite(svc, final, parsed, true)
	return err
}

// Edit decrypts svc's existing file with ids, calls fn with the current
// recipients and mutable values, then re-seals the values under the same
// recipients with a fresh data key. It enforces the two-keyslot rule before
// calling fn (so a legacy single-keyslot file is refused until a second
// keyslot is added with add-keyslot) and never writes when unlocking fails.
func Edit(dir string, svc secrets.Service, ids []age.Identity, opts Options, fn func(recipients []string, values map[string][]byte) error) error {
	if !svc.Valid() {
		return fmt.Errorf("secrets: invalid service: %w", secrets.ErrFormat)
	}
	if len(ids) == 0 {
		return fmt.Errorf("secrets: %s: %w", svc, secrets.ErrIdentity)
	}
	if fn == nil {
		return fmt.Errorf("secrets: %s: %w", svc, secrets.ErrFormat)
	}
	path := filepath.Join(dir, svc.FileName())
	data, err := readRegularLimited(path, maxSecretFileSize)
	if err != nil {
		if errors.Is(err, errFileMissing) {
			return fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrNotFound)
		}
		return fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrFormat)
	}
	defer clear(data)
	recipients, err := recipientsFromData(svc, path, data)
	if err != nil {
		return err
	}
	if err := ValidateKeyslotSet(recipients); err != nil {
		return fmt.Errorf("secrets: %s: %w", svc, err)
	}
	values, err := decryptDataWithOptions(svc, path, data, ids, opts)
	if err != nil {
		return err
	}
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	if err := fn(recipients, values); err != nil {
		return err
	}
	if err := validateSealValues(svc, values); err != nil {
		return err
	}
	final := make(map[string]string, len(values))
	for k, v := range values {
		final[k] = string(v)
	}
	sealer := Sealer{Dir: dir, Recipients: recipients, PluginPaths: opts.PluginPaths, UI: opts.UI, PluginIOTimeout: opts.PluginIOTimeout}
	_, err = sealer.encryptAndWrite(svc, final, recipients, true)
	return err
}

// ValidValueName reports whether name is an allowed flat secret key name.
func ValidValueName(name string) bool {
	return validValueName(name)
}
