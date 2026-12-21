// Package webauthntest is a test-only software WebAuthn authenticator. It
// produces real none, packed self-attestation and packed x5c attestation
// registrations and signed assertions with controllable flags, counters and
// mutations, using only the Go standard library and a small deterministic CBOR
// encoder.
//
// It is never linked by cmd/mc or any non-test package; an import-graph test
// in internal/webauthn enforces that. It is not a bypass: it signs real
// assertions that the full verifier checks.
package webauthntest
