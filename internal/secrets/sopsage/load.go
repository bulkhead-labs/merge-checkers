package sopsage

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	soverage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/logging"
	"github.com/getsops/sops/v3/stores/yaml"
	"github.com/sirupsen/logrus"
	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

const maxSecretFileSize = 1 << 20

var (
	encryptedValuePattern = regexp.MustCompile(`^ENC\[AES256_GCM,data:[A-Za-z0-9+/=]*,iv:[A-Za-z0-9+/=]*,tag:[A-Za-z0-9+/=]*,type:str\]$`)
	valueNamePattern      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

var (
	errFileMissing = errors.New("secrets: file missing")
	errFileInvalid = errors.New("secrets: file invalid")
)

func quietSOPS() {
	logging.SetLevel(logrus.WarnLevel)
}

// Load reads one service's SOPS file from dir and decrypts it in memory using
// ids. Values are returned in a Bundle that redacts itself when formatted.
func Load(dir string, svc secrets.Service, ids []age.Identity) (*secrets.Bundle, error) {
	return LoadWithOptions(dir, svc, ids, Options{})
}

// LoadWithOptions reads one service's SOPS file with explicit plugin keyslot
// options. Plugin executables come only from opts.PluginPaths.
func LoadWithOptions(dir string, svc secrets.Service, ids []age.Identity, opts Options) (*secrets.Bundle, error) {
	quietSOPS()
	if !svc.Valid() {
		return nil, fmt.Errorf("secrets: invalid service: %w", secrets.ErrFormat)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("secrets: %s: %w", svc, secrets.ErrIdentity)
	}
	if _, err := newAgeKeyClient(ids, opts); err != nil {
		return nil, err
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
	values, err := decryptDataWithOptions(svc, path, data, ids, opts)
	if err != nil {
		return nil, err
	}
	bundle := secrets.NewBundle(svc, values)
	for _, v := range values {
		clear(v)
	}
	return bundle, nil
}

func readRegularLimited(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errFileMissing
		}
		return nil, errFileInvalid
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errFileInvalid
	}
	if info.Size() <= 0 || info.Size() > max {
		return nil, errFileInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errFileInvalid
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return nil, errFileInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) == 0 || int64(len(data)) > max {
		return nil, errFileInvalid
	}
	return data, nil
}

func decryptData(svc secrets.Service, path string, data []byte, ids []age.Identity) (map[string][]byte, error) {
	return decryptDataWithOptions(svc, path, data, ids, Options{})
}

func decryptDataWithOptions(svc secrets.Service, path string, data []byte, ids []age.Identity, opts Options) (map[string][]byte, error) {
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
	client, err := newAgeKeyClient(ids, opts)
	if err != nil || len(ids) == 0 {
		return nil, fmt.Errorf("secrets: %s: %s: %w", svc, filepath.Base(path), secrets.ErrIdentity)
	}

	dataKey, err := tree.Metadata.GetDataKeyWithKeyServices(
		[]keyservice.KeyServiceClient{client},
		[]string{soverage.KeyTypeIdentifier},
	)
	if err != nil {
		return nil, decryptError(svc, path)
	}
	defer func() {
		clear(dataKey)
		tree.Metadata.DataKey = nil
	}()

	cipher := aes.NewCipher()
	computedMAC, err := tree.Decrypt(dataKey, cipher)
	if err != nil {
		return nil, decryptError(svc, path)
	}
	storedValue, err := cipher.Decrypt(
		tree.Metadata.MessageAuthenticationCode,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		return nil, decryptError(svc, path)
	}
	storedMAC, ok := storedValue.(string)
	if !ok || subtle.ConstantTimeCompare([]byte(storedMAC), []byte(computedMAC)) != 1 {
		return nil, decryptError(svc, path)
	}

	values := make(map[string][]byte, len(tree.Branches[0]))
	for _, item := range tree.Branches[0] {
		name, ok := item.Key.(string)
		if !ok {
			return nil, formatError(svc, path)
		}
		val, ok := item.Value.(string)
		if !ok || !utf8.ValidString(val) {
			return nil, formatError(svc, path)
		}
		values[name] = []byte(val)
	}
	return values, nil
}

var allowedMetadataFields = map[string]struct{}{
	"age":                {},
	"lastmodified":       {},
	"mac":                {},
	"shamir_threshold":   {},
	"unencrypted_suffix": {},
	"version":            {},
}

func validateRawMetadata(data []byte) error {
	var doc map[string]any
	if err := yamlv3.Unmarshal(data, &doc); err != nil {
		return secrets.ErrFormat
	}
	raw, ok := doc["sops"]
	if !ok {
		return secrets.ErrFormat
	}
	md, ok := raw.(map[string]any)
	if !ok {
		return secrets.ErrFormat
	}
	for field := range md {
		if _, ok := allowedMetadataFields[field]; !ok {
			return secrets.ErrFormat
		}
	}
	return nil
}

func validateTree(tree *sops.Tree) error {
	if tree == nil || len(tree.Branches) != 1 {
		return secrets.ErrFormat
	}
	md := &tree.Metadata
	if len(md.KeyGroups) != 1 {
		return secrets.ErrFormat
	}
	if md.ShamirThreshold != 0 && md.ShamirThreshold != 1 {
		return secrets.ErrFormat
	}
	if md.MessageAuthenticationCode == "" {
		return secrets.ErrFormat
	}
	if md.MACOnlyEncrypted {
		return secrets.ErrFormat
	}
	if md.UnencryptedSuffix != "" && md.UnencryptedSuffix != sops.DefaultUnencryptedSuffix {
		return secrets.ErrFormat
	}
	if md.EncryptedSuffix != "" || md.UnencryptedRegex != "" || md.EncryptedRegex != "" ||
		md.UnencryptedCommentRegex != "" || md.EncryptedCommentRegex != "" {
		return secrets.ErrFormat
	}
	group := md.KeyGroups[0]
	if len(group) == 0 {
		return secrets.ErrFormat
	}
	for _, key := range group {
		amk, ok := key.(*soverage.MasterKey)
		if !ok || amk == nil {
			return secrets.ErrFormat
		}
		if amk.Recipient == "" || amk.EncryptedKey == "" {
			return secrets.ErrFormat
		}
		if err := validateKeyslotRecipient(amk.Recipient); err != nil {
			return secrets.ErrFormat
		}
	}
	for _, item := range tree.Branches[0] {
		name, ok := item.Key.(string)
		if !ok || !validValueName(name) {
			return secrets.ErrFormat
		}
		val, ok := item.Value.(string)
		if !ok || !encryptedValuePattern.MatchString(val) {
			return secrets.ErrFormat
		}
	}
	return nil
}

func validValueName(name string) bool {
	if !utf8.ValidString(name) || !valueNamePattern.MatchString(name) {
		return false
	}
	if name == "sops" || strings.HasSuffix(name, "_unencrypted") {
		return false
	}
	return true
}

func formatError(svc secrets.Service, path string) error {
	return fmt.Errorf("secrets: %s: %s: validate: %w", svc, filepath.Base(path), secrets.ErrFormat)
}

func decryptError(svc secrets.Service, path string) error {
	return fmt.Errorf("secrets: %s: %s: decrypt: %w", svc, filepath.Base(path), secrets.ErrDecrypt)
}
