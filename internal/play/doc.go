// Package play implements the mc play local UI playground: it seeds the
// acme/storefront ghfake world through the control API, follows a person
// through the twelve-step demo over the verified event stream and the gate's
// read API, pushes the storefront pull requests as bob (PR #1 workflow edit
// held then released and merged, PR #2 docs edit approved, PR #3 speed up
// login held by first-check, PR #4 deploy change held then released by carol
// and merged), and prints progress lines and the closing step.
//
// The package is HTTP, SSE and git only. It never writes the gate database or
// event log directly, never seeds credentials or keys, never approves a
// proposal or release for the human and never creates a release request, and
// never imports devstack, tokenadmin, sopsage, testing, ghfake, apitest,
// devstacktest or cmd/mc. Host-only token issuance and the devstack supervisor
// stay in cmd/mc.
package play
