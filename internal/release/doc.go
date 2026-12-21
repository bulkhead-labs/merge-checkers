// Package release implements release requests and approval verification shared
// by the app and the signer. It uses only the standard library plus internal
// engine, facts, events and webauthn packages; it never links go-webauthn or
// CBOR. release.requested is an app-only fact the signer never reads; the
// shared Verify function checks release.recorded assertions for both the app
// and the signer.
package release
