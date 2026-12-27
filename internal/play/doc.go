// Package play implements the mc play local UI playground: it seeds the
// acme/storefront ghfake world through the control API, waits for a human
// enrollment and policy approval over the verified event stream, pushes the
// storefront pull requests as bob (PR #1 workflow edit held, PR #2 docs edit
// approved, PR #3 speed up login held by first-check), tries to merge PR #1
// while held and merges it after release, rechecks the open PRs on the new
// main, creates the release request for the held workflow PR, and reports
// progress.
//
// The package is HTTP, SSE and git only. It never writes the gate database or
// event log directly, never seeds credentials or keys, never approves a
// proposal or release for the human, and never imports devstack, tokenadmin,
// sopsage, testing, ghfake, apitest, devstacktest or cmd/mc. Host-only token
// issuance and the devstack supervisor stay in cmd/mc.
package play
