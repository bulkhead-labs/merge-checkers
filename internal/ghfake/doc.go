// Package ghfake is a stateful local fake of the M1 slice of the GitHub
// REST API, backed by real bare git repositories on disk.
//
// It serves the API under /api/v3/ (GitHub Enterprise-style URLs), GitHub App
// OAuth user sign-in under /login/oauth/authorize, /login/oauth/access_token and
// /login/device/code, git smart HTTP under /{owner}/{repo}.git/, and a fake-only
// control surface under /_ghfake/v1/. The control surface sets up orgs, persona
// users, Apps and installations; it can never mint installation tokens, create
// or edit check runs, or move git refs. Those happen only through the GitHub API
// with the right credential (including App user-to-server logins on check-run
// routes under GitHub's App + person + installed-repo rule; other routes stay
// refused, which is stricter than GitHub).
package ghfake
