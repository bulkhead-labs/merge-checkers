package secrets

import (
	"fmt"
	"strings"
)

// KeyslotKind is one unlock method for a service's SOPS file.
type KeyslotKind string

const (
	// KeyslotAge is an age X25519 key-file identity (tests, mc dev, the
	// existing M5 flow).
	KeyslotAge KeyslotKind = "age"
	// KeyslotSSH is an SSH ed25519 or RSA private key file.
	KeyslotSSH KeyslotKind = "ssh"
	// KeyslotPassphrase is a standard age scrypt-encrypted X25519 identity
	// file; its public recipient is one keyslot in the SOPS file.
	KeyslotPassphrase KeyslotKind = "passphrase"
	// KeyslotTPM is an age-plugin-tpm identity (unattended boot where
	// /dev/tpmrm0 exists).
	KeyslotTPM KeyslotKind = "tpm"
	// KeyslotYubiKey is an age-plugin-yubikey identity (default recovery).
	KeyslotYubiKey KeyslotKind = "yubikey"
)

// Valid reports whether k is a supported keyslot kind.
func (k KeyslotKind) Valid() bool {
	switch k {
	case KeyslotAge, KeyslotSSH, KeyslotPassphrase, KeyslotTPM, KeyslotYubiKey:
		return true
	default:
		return false
	}
}

// RequiresPath reports whether a keyslot spec of kind k must name its file.
func (k KeyslotKind) RequiresPath() bool {
	return k == KeyslotAge || k == KeyslotSSH
}

// IsPlugin reports whether k uses an external age plugin executable.
func (k KeyslotKind) IsPlugin() bool {
	return k == KeyslotTPM || k == KeyslotYubiKey
}

// IsBoot reports whether k can boot without a human (TPM) or with a
// passphrase for sealed boot.
func (k KeyslotKind) IsBoot() bool {
	return k == KeyslotTPM || k == KeyslotPassphrase
}

// IsRecovery reports whether k can serve as a recovery keyslot. A TPM keyslot
// is bound to the machine and is not a recovery method.
func (k KeyslotKind) IsRecovery() bool {
	switch k {
	case KeyslotAge, KeyslotSSH, KeyslotPassphrase, KeyslotYubiKey:
		return true
	default:
		return false
	}
}

// KeyslotSpec is a parsed KIND[:PATH] keyslot specification. Paths for
// passphrase and plugin kinds may be empty when the caller supplies a default.
type KeyslotSpec struct {
	Kind KeyslotKind
	Path string
}

// ParseKeyslotSpec parses KIND[:PATH]. The kind must be one of age, ssh,
// passphrase, tpm or yubikey; age and ssh require a path.
func ParseKeyslotSpec(s string) (KeyslotSpec, error) {
	if s == "" || !validKeyslotSpecText(s) {
		return KeyslotSpec{}, fmt.Errorf("secrets: keyslot spec: %w", ErrFormat)
	}
	kindText, path, _ := strings.Cut(s, ":")
	kind := KeyslotKind(kindText)
	if !kind.Valid() {
		return KeyslotSpec{}, fmt.Errorf("secrets: keyslot kind: %w", ErrFormat)
	}
	if strings.ContainsRune(path, 0) {
		return KeyslotSpec{}, fmt.Errorf("secrets: keyslot path: %w", ErrFormat)
	}
	if kind.RequiresPath() && path == "" {
		return KeyslotSpec{}, fmt.Errorf("secrets: keyslot kind %s requires a path: %w", kind, ErrFormat)
	}
	return KeyslotSpec{Kind: kind, Path: path}, nil
}

func validKeyslotSpecText(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\n' || r == '\r' {
			return false
		}
	}
	return strings.TrimSpace(s) == s
}

// String returns the KIND[:PATH] representation without any key material.
func (s KeyslotSpec) String() string {
	if s.Path == "" {
		return string(s.Kind)
	}
	return string(s.Kind) + ":" + s.Path
}
