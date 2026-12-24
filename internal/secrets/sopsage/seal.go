package sopsage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	soverage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/stores/yaml"
	"github.com/getsops/sops/v3/version"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

// Sealer creates or updates one service's SOPS file for the given keyslot
// recipients. Identities are required only when updating an existing file.
// Plugin recipients run only the executables in PluginPaths (a pinned
// allowlist supplied by cmd/mc). PluginIOTimeout bounds each plugin protocol
// read/write for both existing-file decryption and recipient wrapping; zero
// uses the generous interactive default (120s).
type Sealer struct {
	Dir             string
	Recipients      []string
	Identities      []age.Identity
	PluginPaths     map[string]string
	UI              *PluginUI
	PluginIOTimeout time.Duration
}

// Set creates or updates one value in svc's SOPS file, preserving existing
// values when the file already exists.
func (s Sealer) Set(svc secrets.Service, name string, value []byte) error {
	if !svc.Valid() {
		return fmt.Errorf("secrets: invalid service: %w", secrets.ErrFormat)
	}
	if !validValueName(name) {
		return fmt.Errorf("secrets: %s: value name: %w", svc, secrets.ErrFormat)
	}
	if len(value) == 0 || !utf8.Valid(value) {
		return fmt.Errorf("secrets: %s: value: %w", svc, secrets.ErrFormat)
	}
	_, err := s.seal(svc, map[string][]byte{name: value}, true, false)
	return err
}

// Replace creates svc's SOPS file or replaces all its values. An existing
// file must decrypt with Identities before it is replaced.
func (s Sealer) Replace(svc secrets.Service, values map[string][]byte) error {
	if err := validateSealValues(svc, values); err != nil {
		return err
	}
	_, err := s.seal(svc, values, false, false)
	return err
}

// Create writes svc's SOPS file only if it does not already exist. It never
// reads, decrypts or replaces an existing file, even one this Sealer could
// decrypt, and returns secrets.ErrExists when the target is present. created
// reports that this call created a new target file that remains at the target
// path, including when a failed write could not remove it, so a caller can
// roll back only files this run created.
func (s Sealer) Create(svc secrets.Service, values map[string][]byte) (created bool, err error) {
	if err := validateSealValues(svc, values); err != nil {
		return false, err
	}
	return s.seal(svc, values, false, true)
}

func validateSealValues(svc secrets.Service, values map[string][]byte) error {
	if !svc.Valid() {
		return fmt.Errorf("secrets: invalid service: %w", secrets.ErrFormat)
	}
	for name, value := range values {
		if !validValueName(name) {
			return fmt.Errorf("secrets: %s: value name: %w", svc, secrets.ErrFormat)
		}
		if len(value) == 0 || !utf8.Valid(value) {
			return fmt.Errorf("secrets: %s: value: %w", svc, secrets.ErrFormat)
		}
	}
	return nil
}

func (s Sealer) seal(svc secrets.Service, incoming map[string][]byte, merge, createOnly bool) (created bool, err error) {
	quietSOPS()
	if len(s.Recipients) == 0 {
		return false, fmt.Errorf("secrets: %s: no recipients: %w", svc, secrets.ErrFormat)
	}
	recipients := make([]string, 0, len(s.Recipients))
	for _, r := range s.Recipients {
		if err := validateKeyslotRecipient(r); err != nil {
			return false, fmt.Errorf("secrets: %s: recipient: %w", svc, secrets.ErrFormat)
		}
		recipients = append(recipients, r)
	}

	path := filepath.Join(s.Dir, svc.FileName())
	var existing map[string][]byte
	replaceExisting := false
	if createOnly {
		// Refuse an existing file without reading or decrypting it. The
		// create-only hard link in writeAtomic also refuses a file that
		// appears after this check.
		if _, statErr := os.Lstat(path); statErr == nil {
			return false, fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrExists)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return false, fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrFormat)
		}
	} else {
		data, readErr := readRegularLimited(path, maxSecretFileSize)
		switch {
		case errors.Is(readErr, errFileMissing):
		case readErr != nil:
			return false, fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrFormat)
		default:
			if len(s.Identities) == 0 {
				return false, fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrIdentity)
			}
			existing, err = decryptDataWithOptions(svc, path, data, s.Identities, Options{PluginPaths: s.PluginPaths, UI: s.UI, PluginIOTimeout: s.PluginIOTimeout})
			if err != nil {
				return false, err
			}
			replaceExisting = true
		}
	}
	defer func() {
		for _, v := range existing {
			clear(v)
		}
	}()

	final := make(map[string]string, len(existing)+len(incoming))
	if merge {
		for k, v := range existing {
			final[k] = string(v)
		}
	}
	for k, v := range incoming {
		final[k] = string(v)
	}
	return s.encryptAndWrite(svc, final, recipients, replaceExisting)
}

func (s Sealer) encryptAndWrite(svc secrets.Service, final map[string]string, recipients []string, replaceExisting bool) (created bool, err error) {
	quietSOPS()
	names := make([]string, 0, len(final))
	for name := range final {
		names = append(names, name)
	}
	sort.Strings(names)
	branch := make(sops.TreeBranch, 0, len(names))
	for _, name := range names {
		branch = append(branch, sops.TreeItem{Key: name, Value: final[name]})
	}
	group := make(sops.KeyGroup, 0, len(recipients))
	for _, r := range recipients {
		group = append(group, &soverage.MasterKey{Recipient: r})
	}
	tree := sops.Tree{
		Metadata: sops.Metadata{
			KeyGroups:         []sops.KeyGroup{group},
			ShamirThreshold:   0,
			Version:           version.Version,
			UnencryptedSuffix: sops.DefaultUnencryptedSuffix,
			LastModified:      time.Now().UTC(),
		},
		Branches: sops.TreeBranches{branch},
	}

	client, err := newAgeKeyClient(nil, Options{PluginPaths: s.PluginPaths, UI: s.UI, PluginIOTimeout: s.PluginIOTimeout})
	if err != nil {
		return false, fmt.Errorf("secrets: %s: data key encryption failed", svc)
	}
	dataKey, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{client})
	if len(errs) > 0 || len(dataKey) != 32 {
		clear(dataKey)
		return false, fmt.Errorf("secrets: %s: data key encryption failed", svc)
	}
	defer clear(dataKey)

	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		return false, fmt.Errorf("secrets: %s: tree encryption failed", svc)
	}
	tree.Metadata.LastModified = time.Now().UTC()
	encMAC, err := cipher.Encrypt(mac, dataKey, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return false, fmt.Errorf("secrets: %s: mac encryption failed", svc)
	}
	tree.Metadata.MessageAuthenticationCode = encMAC

	store := yaml.NewStore(&config.YAMLStoreConfig{})
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		return false, fmt.Errorf("secrets: %s: emit failed", svc)
	}
	defer clear(out)
	created, err = writeAtomic(s.Dir, svc.FileName(), out, replaceExisting)
	if err != nil {
		return created, fmt.Errorf("secrets: %s: write failed", svc)
	}
	return created, nil
}

// writeAtomicDirSync is a test seam for injecting a directory fsync failure
// after the target has been published. Production always calls os.File.Sync.
var writeAtomicDirSync = func(d *os.File) error { return d.Sync() }

func writeAtomic(dir, name string, data []byte, replace bool) (created bool, err error) {
	if dir == "" {
		return false, errors.New("secrets: empty directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false, errors.New("secrets: directory is not a directory")
	}

	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	target := filepath.Join(dir, name)
	done := false
	createdTarget := false
	var createdInfo os.FileInfo
	defer func() {
		if done {
			return
		}
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		if createdTarget {
			// Only unlink a target that is still the file this call linked.
			cur, statErr := os.Lstat(target)
			if statErr == nil && createdInfo != nil && !os.SameFile(createdInfo, cur) {
				// A concurrent writer replaced the path; leave its file alone.
			} else if statErr == nil {
				if rmErr := os.Remove(target); rmErr != nil && !os.IsNotExist(rmErr) {
					if err == nil {
						err = rmErr
					} else {
						err = errors.Join(err, rmErr)
					}
				}
			}
			if cur, statErr := os.Lstat(target); statErr == nil && (createdInfo == nil || os.SameFile(createdInfo, cur)) {
				created = true
			}
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	// Open the directory before publishing so a failure there cannot leave a
	// newly linked target behind. On create-only failures after publication
	// (temp removal or directory fsync), the deferred cleanup unlinks the
	// target it just created if it is still the same file. An existing target
	// being replaced is not unlinked.
	d, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	if replace {
		if err := os.Rename(tmpName, target); err != nil {
			return false, err
		}
	} else {
		if err := os.Link(tmpName, target); err != nil {
			return false, err
		}
		createdTarget = true
		createdInfo, _ = os.Lstat(target)
		if err := os.Remove(tmpName); err != nil {
			return false, err
		}
	}
	if err := writeAtomicDirSync(d); err != nil {
		return false, err
	}
	done = true
	if createdTarget {
		return true, nil
	}
	return false, nil
}
