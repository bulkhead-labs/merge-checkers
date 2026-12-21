package mds3

import "errors"

// Metadata loading, trust and expiry refusals. Every failure is a distinct
// sentinel error; callers fail closed on any non-nil error.
var (
	// ErrMetadataMissing means no metadata path is configured or the file
	// does not exist.
	ErrMetadataMissing = errors.New("mds3: metadata missing")
	// ErrMetadataRead means the configured metadata could not be read.
	ErrMetadataRead = errors.New("mds3: metadata read failed")
	// ErrMetadataTooLarge means the configured metadata exceeds the size cap.
	ErrMetadataTooLarge = errors.New("mds3: metadata too large")
	// ErrMetadataMalformed means the BLOB is not a strict MDS3 compact JWS
	// with valid required fields, entries and metadata statements.
	ErrMetadataMalformed = errors.New("mds3: metadata malformed")
	// ErrMetadataAlgorithm means the BLOB JWS alg is not an accepted
	// asymmetric algorithm.
	ErrMetadataAlgorithm = errors.New("mds3: metadata unsupported algorithm")
	// ErrMetadataTrust means the BLOB signing certificate chain does not
	// verify to the pinned trust roots at the verification clock.
	ErrMetadataTrust = errors.New("mds3: metadata trust chain refused")
	// ErrMetadataSignature means the BLOB JWS signature does not verify.
	ErrMetadataSignature = errors.New("mds3: metadata signature refused")
	// ErrMetadataExpired means nextUpdate is missing or not strictly after
	// the verification clock.
	ErrMetadataExpired = errors.New("mds3: metadata expired")
)

// Entry status refusals.
var (
	// ErrEntryStatusMissing means the entry has no status reports.
	ErrEntryStatusMissing = errors.New("mds3: entry has no status report")
	// ErrEntryStatusUnknown means the latest status is not a known MDS3 status.
	ErrEntryStatusUnknown = errors.New("mds3: entry status unknown")
	// ErrEntryStatusRefused means the latest status is revoked, compromised
	// or otherwise refused.
	ErrEntryStatusRefused = errors.New("mds3: entry status refused")
)

// Direct attestation refusals.
var (
	// ErrAttestationFormat means fmt is not packed.
	ErrAttestationFormat = errors.New("mds3: attestation format refused")
	// ErrAttestationMalformed means the packed attestation statement has
	// malformed fields or authenticator data.
	ErrAttestationMalformed = errors.New("mds3: attestation malformed")
	// ErrAttestationMissing means packed direct attestation with a non-empty
	// x5c certificate chain is required but absent.
	ErrAttestationMissing = errors.New("mds3: direct attestation x5c missing")
	// ErrAttestationAlgorithm means the attestation alg or leaf key type is
	// not an accepted ES256/RS256 combination.
	ErrAttestationAlgorithm = errors.New("mds3: attestation algorithm refused")
	// ErrAttestationSignature means the attestation signature does not verify.
	ErrAttestationSignature = errors.New("mds3: attestation signature refused")
	// ErrAttestationCertificate means an attestation certificate is malformed,
	// not a leaf certificate, or not valid at the verification clock.
	ErrAttestationCertificate = errors.New("mds3: attestation certificate refused")
	// ErrAttestationAAGUID means the AAGUID extension is critical, malformed
	// or does not match the authenticator data AAGUID.
	ErrAttestationAAGUID = errors.New("mds3: attestation AAGUID refused")
	// ErrAttestationChain means the attestation certificate chain does not
	// verify to the metadata entry's attestation root certificates.
	ErrAttestationChain = errors.New("mds3: attestation chain refused")
)
