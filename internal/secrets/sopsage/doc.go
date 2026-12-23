// Package sopsage reads and seals standard SOPS YAML files with multiple age
// keyslots: age X25519, SSH ed25519/RSA, passphrase (scrypt-encrypted X25519
// identity files), TPM and YubiKey plugins (pinned executable allowlist). It
// is the only package that imports getsops/sops, and its in-process key
// service handles age keys only with caller-injected identities and explicit
// plugin paths.
package sopsage
