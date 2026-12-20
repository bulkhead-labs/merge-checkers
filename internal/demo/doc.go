// Package demo implements the mc demo walkthrough against ghfake: world
// setup through the fake-only control API, the person-side GitHub REST
// client, git pushes over ghfake smart HTTP, the SSE event tail, narration,
// and failure diagnostics with token redaction. It runs no test helpers and
// uses the same policy, token, engine, signer and audit paths as production.
package demo
