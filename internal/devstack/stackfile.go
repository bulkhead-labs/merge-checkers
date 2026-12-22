package devstack

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// StackFileVersion is the schema version written to stack.json.
const StackFileVersion = 1

// GhfakeInfo holds the URLs ghfake printed in its ready line.
type GhfakeInfo struct {
	APIURL string `json:"api_url"`
	GitURL string `json:"git_url"`
}

// ServiceInfo holds the URL a role printed in its ready line.
type ServiceInfo struct {
	URL string `json:"url"`
}

// StackFile is the content of <stack-dir>/stack.json. Tests and tooling find
// ports, the database and the dev App id only through this file.
type StackFile struct {
	Version     int          `json:"version"`
	Name        string       `json:"name"`
	StackDir    string       `json:"stack_dir"`
	Roles       []string     `json:"roles"`
	DatabaseURL string       `json:"database_url"`
	PostgresDSN string       `json:"postgres_dsn"`
	Ghfake      GhfakeInfo   `json:"ghfake"`
	App         *ServiceInfo `json:"app,omitempty"`
	Signer      *ServiceInfo `json:"signer,omitempty"`
	Model       *ServiceInfo `json:"model,omitempty"`
	AppID       string       `json:"app_id,omitempty"`
}

// StackFilePath returns the path of the stack file for a stack directory.
func StackFilePath(stackDir string) string {
	return filepath.Join(stackDir, "stack.json")
}

// ReadStack reads and validates stack.json from stackDir.
func ReadStack(stackDir string) (*StackFile, error) {
	path := StackFilePath(stackDir)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read stack file %s: %w", path, err)
	}
	var sf StackFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("parse stack file %s: %w", path, err)
	}
	if sf.Version != StackFileVersion {
		return nil, fmt.Errorf("stack file %s has version %d, want %d", path, sf.Version, StackFileVersion)
	}
	if sf.StackDir == "" || sf.DatabaseURL == "" || sf.Ghfake.APIURL == "" {
		return nil, errors.New("stack file is incomplete")
	}
	return &sf, nil
}

// writeStack writes stack.json atomically with mode 0600.
func writeStack(stackDir string, sf *StackFile) error {
	if sf.Version == 0 {
		sf.Version = StackFileVersion
	}
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return fmt.Errorf("encode stack file: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(StackFilePath(stackDir), data, 0o600)
}

// writeFileAtomic writes data to a temporary file in the same directory and
// renames it over path with mode perm.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
