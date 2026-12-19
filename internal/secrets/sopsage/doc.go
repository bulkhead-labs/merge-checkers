// Package sopsage reads and seals standard SOPS YAML files using only age
// key-file keyslots. It is the only package that imports getsops/sops, and its
// in-process key service handles age keys only with caller-injected identities.
package sopsage
