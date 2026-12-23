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

// Sealer creates or updates one service's SOPS file for the given age
// recipients. Identities are required only when updating an existing file.
type Sealer struct {
	Dir        string
	Recipients []string
	Identities []age.Identity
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
	return s.seal(svc, map[string][]byte{name: value}, true)
}

// Replace creates svc's SOPS file or replaces all its values. An existing
// file must decrypt with Identities before it is replaced.
func (s Sealer) Replace(svc secrets.Service, values map[string][]byte) error {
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
	return s.seal(svc, values, false)
}

func (s Sealer) seal(svc secrets.Service, incoming map[string][]byte, merge bool) error {
	quietSOPS()
	if len(s.Recipients) == 0 {
		return fmt.Errorf("secrets: %s: no recipients: %w", svc, secrets.ErrFormat)
	}
	recipients := make([]string, 0, len(s.Recipients))
	for _, r := range s.Recipients {
		if _, err := age.ParseX25519Recipient(r); err != nil {
			return fmt.Errorf("secrets: %s: recipient: %w", svc, secrets.ErrFormat)
		}
		recipients = append(recipients, r)
	}

	path := filepath.Join(s.Dir, svc.FileName())
	var existing map[string][]byte
	replaceExisting := false
	data, err := readRegularLimited(path, maxSecretFileSize)
	switch {
	case errors.Is(err, errFileMissing):
	case err != nil:
		return fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrFormat)
	default:
		if len(s.Identities) == 0 {
			return fmt.Errorf("secrets: %s: %s: %w", svc, svc.FileName(), secrets.ErrIdentity)
		}
		existing, err = decryptData(svc, path, data, s.Identities)
		if err != nil {
			return err
		}
		replaceExisting = true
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
		mk, err := soverage.MasterKeyFromRecipient(r)
		if err != nil {
			return fmt.Errorf("secrets: %s: recipient: %w", svc, secrets.ErrFormat)
		}
		group = append(group, mk)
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

	encClient := &ageKeyClient{}
	dataKey, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{encClient})
	if len(errs) > 0 || len(dataKey) != 32 {
		clear(dataKey)
		return fmt.Errorf("secrets: %s: data key encryption failed", svc)
	}
	defer clear(dataKey)

	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		return fmt.Errorf("secrets: %s: tree encryption failed", svc)
	}
	tree.Metadata.LastModified = time.Now().UTC()
	encMAC, err := cipher.Encrypt(mac, dataKey, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("secrets: %s: mac encryption failed", svc)
	}
	tree.Metadata.MessageAuthenticationCode = encMAC

	store := yaml.NewStore(&config.YAMLStoreConfig{})
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		return fmt.Errorf("secrets: %s: emit failed", svc)
	}
	defer clear(out)
	if err := writeAtomic(s.Dir, svc.FileName(), out, replaceExisting); err != nil {
		return fmt.Errorf("secrets: %s: write failed", svc)
	}
	return nil
}

// writeAtomicDirSync is a test seam for injecting a directory fsync failure
// after the target has been published. Production always calls os.File.Sync.
var writeAtomicDirSync = func(d *os.File) error { return d.Sync() }

func writeAtomic(dir, name string, data []byte, replace bool) (err error) {
	if dir == "" {
		return errors.New("secrets: empty directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("secrets: directory is not a directory")
	}

	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	target := filepath.Join(dir, name)
	done := false
	createdTarget := false
	defer func() {
		if done {
			return
		}
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		if createdTarget {
			if rmErr := os.Remove(target); rmErr != nil && !os.IsNotExist(rmErr) {
				if err == nil {
					err = rmErr
				} else {
					err = errors.Join(err, rmErr)
				}
			}
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Open the directory before publishing so a failure there cannot leave a
	// newly linked target behind. On create-only failures after publication
	// (temp removal or directory fsync), the deferred cleanup unlinks the
	// target it just created. An existing target being replaced is not unlinked.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if replace {
		if err := os.Rename(tmpName, target); err != nil {
			return err
		}
	} else {
		if err := os.Link(tmpName, target); err != nil {
			return err
		}
		createdTarget = true
		if err := os.Remove(tmpName); err != nil {
			return err
		}
	}
	if err := writeAtomicDirSync(d); err != nil {
		return err
	}
	done = true
	return nil
}
