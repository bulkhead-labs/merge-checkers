// Package play implements the mc play local UI playground: it seeds a ghfake
// world through the control API, waits for a human enrollment and policy
// approval over the verified event stream, pushes two pull requests as bob,
// creates a release request for the held workflow PR, and reports progress.
//
// The package is HTTP, SSE and git only. It never writes the gate database or
// event log directly, never seeds credentials or keys, never approves a
// proposal or release for the human, and never imports devstack, tokenadmin,
// sopsage, testing, ghfake, apitest, devstacktest or cmd/mc. Host-only token
// issuance and the devstack supervisor stay in cmd/mc.
package play
