// Package ghfake is a stateful local fake of the M1 slice of the GitHub
// REST API, backed by real bare git repositories on disk.
//
// It serves the API under /api/v3/ (GitHub Enterprise-style URLs), GitHub App
// OAuth user sign-in under /login/oauth/authorize and /login/oauth/access_token,
// git smart HTTP under /{owner}/{repo}.git/, and a fake-only control surface
// under /_ghfake/v1/. The control surface sets up orgs, persona users, Apps and
// installations; it can never mint installation tokens, create or edit check
// runs, or move git refs. Those happen only through the GitHub API with the
// right credential.
package ghfake
