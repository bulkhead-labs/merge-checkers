// Package webauthn verifies WebAuthn authentication assertions over
// authenticatorData || sha256(clientDataJSON) using a stored ES256 P-256
// public key. It is shared by the app and the signer, uses only the Go
// standard library, performs no I/O and reads no clock.
//
// The verifier is deliberately strict: exact origin, no cross-origin or
// top-origin client data, a 37-byte authenticator data block with no
// attested-credential or extension data, no duplicate client-data JSON keys,
// and ES256 over P-256 only. Every failure is a *Error whose Reason comes
// from the closed set in reason.go. The contract is in
// docs/spec/webauthn-assertion.md.
package webauthn
