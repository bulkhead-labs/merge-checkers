// Package github is Merge Checkers' GitHub client. It wraps go-github behind
// an explicit API base URL, refuses redirects, caps response sizes and never
// falls back to api.github.com. The signer is its only caller in v0.1; #15
// extends it for ingest, doctor and the app.
package github
