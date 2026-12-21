# Offline FIDO MDS3 attestation verification

This is the contract for `internal/mds3`, the app-only, standard-library-only
offline verifier for FIDO Metadata Service v3 (MDS3) BLOBs and direct packed
x5c WebAuthn attestation, and for the enrollment gate built on it (#61). It
performs no network I/O, imports no HTTP package, and has no download, refresh
or background fetch path. The signer keeps its stdlib-only, no-CBOR,
no-go-webauthn import graph and does not import `internal/mds3`; the engine's
release-time AAGUID membership rule is unchanged.

## License and how metadata is bundled

The FIDO Metadata Usage Terms (for Relying Parties or Service Providers) do
not allow republishing or redistributing the MDS3 BLOB or metadata statements
in a public repository. The license-compatible way to meet the design's "bundled
offline in the image" requirement is therefore:

- **No FIDO MDS data is committed to this repository.** No BLOB, filtered
  subset, vendor metadata statement, vendor certificate list or vendor AAGUID
  list is checked in, and the repo has no download script.
- A release/packaging step outside the repo (the operator or build pipeline)
  downloads the MDS3 BLOB from FIDO under the operator's accepted FIDO
  Metadata Usage Terms and places it **unmodified**, read-only in the image at
  the configured non-secret path `MC_MDS3_METADATA` (for example
  `/etc/merge-checkers/mds3-blob.jwt`). Empty or unset means no metadata is
  configured. No download happens at runtime.
- The BLOB signing trust anchor (GlobalSign Root R46, the root of the FIDO
  MDS3 signing chain) is pinned in source (`mds3.PinnedRoots`). There is no
  environment variable or flag to override trust anchors or expiry
  (`AGENTS.md` rule 7). Tests inject synthetic roots through Go options.
- Operators must refresh the bundled file before its `nextUpdate` passes; an
  expired BLOB fails closed whenever a policy allowlist applies.
- Tests and this repository's fixtures are **synthetic**: generated in-process
  with test keys, certificates, fake AAGUIDs and injected trust roots
  (`internal/mds3/mds3test`), never real FIDO metadata.

## Metadata loader and strict JWS verification

`mds3.NewVerifier(path, roots)` reads the configured file lazily once and
caches either the verified parsed BLOB or the load error (a missing, unreadable
or broken bundle is never treated as empty metadata). `Load(now)` re-checks
expiry against the verification clock on every call.

- The file must be a compact JWS with exactly three non-empty unpadded,
  canonical base64url segments (no padding, no whitespace, no non-canonical
  trailing bits).
- The header must be strict UTF-8 JSON with no duplicate keys and only the
  fields `alg`, `typ` and `x5c`. `alg` is `ES256` or `RS256`; `alg: none`,
  HMAC, unknown algorithms, `crit`, `jku`, `jwk`, `x5u` and other headers are
  refused. `typ`, when present, must be `JWT`. `x5c` is a non-empty array of
  standard-base64 DER certificates.
- The `x5c` chain must verify from a non-CA leaf certificate with
  `digitalSignature` key usage (when key usage is present) through `x5c`
  intermediates to the pinned trust roots with `crypto/x509` at the
  verification clock. System roots are never consulted. Then the leaf key must
  verify the JWS signature over `header.payload` with the declared algorithm
  (`ES256` on P-256 or `RS256`). A wrong root, expired/not-yet-valid signing
  chain or broken chain is `ErrMetadataTrust`; a bad signature is
  `ErrMetadataSignature`; unsupported algorithms are `ErrMetadataAlgorithm`.
- The payload must be strict UTF-8 JSON with no duplicate keys anywhere in the
  tree, and must have a non-empty `legalHeader`, integer `no >= 1`, a
  `nextUpdate` date in `YYYY-MM-DD` form, and an `entries` array. Each entry
  must be a JSON object. Entries without a payload `aaguid` (real MDS3
  U2F/UAF entries use `attestationCertificateKeyIdentifiers` or `aaid`) are
  ignored when indexing AAGUIDs because they can never match a 16-byte
  WebAuthn AAGUID. Entries with a payload `aaguid` need a parseable UUID
  AAGUID (normalized to 32 lowercase hex), a `metadataStatement` object whose
  `aaguid` equals the entry's AAGUID, and an `attestationRootCertificates`
  array of base64 DER certificates that all parse. An empty
  `attestationRootCertificates` array is allowed: the entry stays indexed and
  **known** with an empty root pool, so selecting it fails closed with
  `ErrAttestationChain` in `VerifyAttestation` instead of downgrading it to an
  unknown entry (decision 9). A missing `attestationRootCertificates` field,
  duplicate entry AAGUIDs, metadataStatement AAGUID mismatch, malformed JSON,
  wrong types or invalid certificates are `ErrMetadataMalformed`. Any
  structural or signature failure fails the whole bundle closed.
- `nextUpdate` is parsed as `YYYY-MM-DD 00:00:00 UTC`. It must be strictly after
  the verification clock; equal or earlier is `ErrMetadataExpired`.

Failure sentinels are distinct: `ErrMetadataMissing`, `ErrMetadataRead`,
`ErrMetadataTooLarge`, `ErrMetadataMalformed`, `ErrMetadataAlgorithm`,
`ErrMetadataTrust`, `ErrMetadataSignature` and `ErrMetadataExpired`.

### Trust anchor scope and residual risk

The pinned trust anchor is the public, general-purpose GlobalSign Root R46
certificate as FIDO publishes it. No leaf issuer/subject or signer-key pin is
applied beyond the JWS chain checks above (non-CA leaf with `digitalSignature`
key usage, `ES256`/`RS256`, valid at the verification clock), so any
certificate chaining to that root and satisfying the JWS shape could sign a
BLOB file. Exposure is bounded because the BLOB is an operator-supplied,
read-only local file bundled under the FIDO Metadata Usage Terms and is never
downloaded at runtime. Offline CRL/OCSP is not checked for the BLOB signing
chain or attestation chains; MDS3 status reports and `nextUpdate` expiry cover
revocation at this layer. Pinning FIDO's signer certificate or leaf identity is
deferred until FIDO publishes a stable long-lived one; this residual risk is
accepted for v0.1.

## Entry status rules

Each entry's `statusReports` array is scanned and the latest report wins
(latest `effectiveDate`; later array item on a tie). An entry with more than
one status report must date every report: an undated report alongside other
reports is `ErrMetadataMalformed`, so an undated report can never override a
refused status and a refused undated report can never be overridden by a dated
accepted one. A single undated report is used as-is. The latest status must be
a known MDS3 status and must not be one of:

- `REVOKED`
- `RETIRED`
- `ATTESTATION_KEY_COMPROMISE`
- `USER_KEY_REMOTE_COMPROMISE`
- `USER_KEY_PHYSICAL_COMPROMISE`
- `USER_VERIFICATION_BYPASS`

Missing status reports, unknown status strings and the refused statuses above
fail closed (`ErrEntryStatusMissing`, `ErrEntryStatusUnknown`,
`ErrEntryStatusRefused`). Accepted known statuses in v0.1:
`NOT_FIDO_CERTIFIED`, `FIDO_CERTIFIED`, `FIDO_CERTIFIED_L1`,
`FIDO_CERTIFIED_L1plus`, `FIDO_CERTIFIED_L2`, `FIDO_CERTIFIED_L2plus`,
`FIDO_CERTIFIED_L3`, `FIDO_CERTIFIED_L3plus`, `FIPS140_CERTIFIED_L1` through
`FIPS140_CERTIFIED_L4`, `UPDATE_AVAILABLE` and `SELF_ASSERTION_SUBMITTED`. No
certification-level policy is enforced in v0.1.

## Direct packed x5c attestation

When an allowlisted AAGUID is known in the verified metadata bundle, enrollment
requires a direct attestation statement, verified against that entry at the
service clock:

- `fmt` must be `packed` and `attStmt.x5c` must be present and non-empty.
  `none`, other formats and packed self attestation (no `x5c`) are refused.
- The packed `alg` must be `ES256` (`-7`) or `RS256` (`-257`), matching the
  leaf certificate key type.
- The leaf certificate's signature over `authenticatorData ‖
  sha256(clientDataJSON)` must verify with the declared algorithm.
- Packed certificate requirements: the leaf is a non-CA certificate, has
  `digitalSignature` key usage when key usage is present, and is valid (as is
  every certificate in `x5c`) at the verification clock.
- The FIDO AAGUID extension (`1.3.6.1.4.1.45724.1.1.4`) is optional. When
  present it must be non-critical, must be a DER OCTET STRING of exactly 16
  bytes, and must equal the authenticator data AAGUID (which must equal the
  metadata entry AAGUID). Critical, duplicate, malformed or mismatched
  extensions are refused.
- The chain must verify with `crypto/x509` at the verification clock from the
  leaf through the `x5c` intermediates to one of the metadata entry's
  `attestationRootCertificates`. System roots are never used. Offline CRL/OCSP
  is not available; MDS3 status and `nextUpdate` expiry cover revocation.

Registration protocol checks (challenge, origin, RP ID hash, flags, credential
public key and authenticator data parsing) remain with go-webauthn in
`internal/enroll`; this layer adds the MDS3 trust anchor, status, expiry and
packed x5c checks on the parsed statement. Failure sentinels are distinct:
`ErrAttestationFormat`, `ErrAttestationMalformed`, `ErrAttestationMissing`,
`ErrAttestationAlgorithm`, `ErrAttestationSignature`,
`ErrAttestationCertificate`, `ErrAttestationAAGUID` and `ErrAttestationChain`.
No partial acceptance is allowed.

## Policy and enrollment semantics

The gate applies only when a verified policy exists with a non-empty
`release.aaguids` allowlist. An empty allowlist (including bootstrap and
default installs) needs no metadata and behaves as before. Allowlist entries
are matched exactly and case-sensitively as strings against the credential's
32-lowercase-hex AAGUID (`credential.enrolled.aaguid`); operators must write
MDS3's hyphenated UUIDs in 32-lowercase-hex form. UUID-form or uppercase
entries never match and fail closed (policy validation does not normalize
entries).

- **`redeemEnrollInvite`** returns `WebAuthnCreationOptions.attestation:
  "direct"` when the current verified policy has a non-empty
  `release.aaguids`; otherwise `"none"`. Invalid policy facts fail closed as
  before.
- **`finishEnroll`** applies, in the write transaction before appending
  `credential.enrolled` and using the latest verified policy and service
  clock:
  1. AAGUID not in the allowlist → `403 forbidden` (decision 9: a non-empty
     allowlist refuses unlisted AAGUIDs).
  2. Allowlisted AAGUID **known in MDS3** → the metadata bundle must be
     present, signature-valid, unexpired and untampered, the entry status
     acceptable, and a valid direct packed x5c attestation must verify against
     that entry. Missing/tampered/expired metadata, missing/self/none
     attestation, bad chain, mismatched AAGUID and revoked/compromised/bypass
     or unknown status all fail closed with `403 forbidden`.
  3. Allowlisted AAGUID **absent from a valid metadata bundle** → passes
     without MDS3 attestation (decision 9: MDS3 is not a prerequisite for an
     explicit allowlist entry); `none`/self attestation is acceptable for it.

Missing, unreadable, tampered or expired metadata with a non-empty allowlist
fails closed even before entry lookup, so a broken bundle can never silently
skip verification of known models. With an empty allowlist, missing, broken or
expired metadata does not affect enrollment or release.

Every refusal is `ErrForbidden` (`403 forbidden`), writes no events and leaves
the invite and challenge unconsumed (transaction rollback). No new event types
or payload fields are introduced: `credential.enrolled` still carries AAGUID
and backup-eligible, and the signer still checks the allowlist by log
membership only. The bootstrap first key is enrolled before any policy exists
and is not MDS3-gated; credentials enrolled before an allowlist existed are
not retroactively attested. No flag, mode or environment variable skips
metadata, expiry, trust anchors or attestation checks.

## Tests and import rules

Tests (`S-61-1`, `S-61-2`) live in `internal/mds3`, `internal/enroll` and
`internal/api/httpapi` and use synthetic fixtures with injected roots only.
The software authenticator (`internal/webauthn/webauthntest`) emits packed x5c
registrations from a configurable synthetic chain and signing key. Import-graph
tests assert `internal/mds3` imports no `net/http`, `internal/signer` imports no
`internal/mds3`, go-webauthn or CBOR, `cmd/mc` links no fixture helper, and no
environment variable or flag overrides trust anchors or expiry.
