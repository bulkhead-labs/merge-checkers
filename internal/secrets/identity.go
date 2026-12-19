package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"filippo.io/age"
)

const maxIdentityFileSize = 64 << 10

// GenerateIdentityFile writes a fresh X25519 age identity to path and returns
// the matching recipient. The file is created exclusively with mode 0600 and
// its parent directory is created with mode 0700 if needed.
func GenerateIdentityFile(path string) (recipient string, err error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", fmt.Errorf("secrets: generate identity: %w", err)
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("secrets: identity directory: %w", err)
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return "", fmt.Errorf("secrets: identity directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("secrets: identity directory: %w", ErrIdentity)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("secrets: identity file exists: %w", fs.ErrExist)
		}
		return "", fmt.Errorf("secrets: create identity file: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return "", fmt.Errorf("secrets: identity file mode: %w", err)
	}
	line := []byte(id.String() + "\n")
	_, writeErr := f.Write(line)
	clear(line)
	if writeErr != nil {
		return "", fmt.Errorf("secrets: write identity file: %w", writeErr)
	}
	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("secrets: sync identity file: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("secrets: close identity file: %w", err)
	}
	ok = true
	return id.Recipient().String(), nil
}

// LoadIdentityFile reads X25519 identities from path. The file must be a
// regular file owned by the current user, with no group or other permissions,
// at most 64 KiB, and contain at least one X25519 identity. No environment
// variable, default path or fallback is consulted.
func LoadIdentityFile(path string) ([]age.Identity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("secrets: identity file missing: %w", ErrIdentity)
		}
		return nil, fmt.Errorf("secrets: identity file: %w", ErrIdentity)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secrets: identity file type: %w", ErrIdentity)
	}
	if info.Size() <= 0 || info.Size() > maxIdentityFileSize {
		return nil, fmt.Errorf("secrets: identity file size: %w", ErrIdentity)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secrets: identity file permissions: %w", ErrIdentity)
	}
	if err := checkOwner(info); err != nil {
		return nil, err
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("secrets: identity file open: %w", ErrIdentity)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("secrets: identity file changed: %w", ErrIdentity)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxIdentityFileSize+1))
	if err != nil || len(data) == 0 || len(data) > maxIdentityFileSize {
		return nil, fmt.Errorf("secrets: identity file read: %w", ErrIdentity)
	}
	defer clear(data)

	parsed, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil || len(parsed) == 0 {
		return nil, fmt.Errorf("secrets: identity file parse: %w", ErrIdentity)
	}
	out := make([]age.Identity, 0, len(parsed))
	for _, id := range parsed {
		if _, ok := id.(*age.X25519Identity); !ok {
			return nil, fmt.Errorf("secrets: identity type: %w", ErrIdentity)
		}
		out = append(out, id)
	}
	return out, nil
}

func checkOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("secrets: identity file owner: %w", ErrIdentity)
	}
	return nil
}
