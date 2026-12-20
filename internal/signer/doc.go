// Package signer implements the signer role: the only process that holds the
// GitHub App key, mints purpose-scoped read tokens and settles decisions by
// reloading facts, recomputing with engine.Decide and posting check runs.
// cmd/mc loads the encrypted key and passes an appkey.JWTSigner; this package
// never links sopsage or ghfake.
package signer
