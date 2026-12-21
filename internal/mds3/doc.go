// Package mds3 verifies FIDO Metadata Service v3 (MDS3) BLOBs and packed x5c
// (direct) WebAuthn attestation statements offline, using only the Go standard
// library. It performs no network I/O and imports no HTTP package.
//
// Operators bundle an unmodified MDS3 BLOB offline at the configured image
// path (MC_MDS3_METADATA); this package never downloads, refreshes or embeds
// FIDO metadata. The BLOB signing trust anchor is pinned in source. Tests use
// synthetic metadata and injected trust roots only.
//
// It is app-only: the signer keeps its stdlib-only, no-CBOR import graph and
// the engine's release-time AAGUID membership rule is unchanged.
package mds3
