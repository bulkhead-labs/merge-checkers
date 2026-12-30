// Package engine is Merge Checkers' pure decision function.
//
// Decide takes a policy, verdicts, releases and the decision's subject, and
// returns a Decision. It has no clock, no randomness, no I/O, no goroutines
// and no package-level mutable state. The app and the signer import this same
// package, so they cannot disagree about an outcome.
//
// Every Go zero value is the strict one: OutcomeHeld, VerdictError,
// ModeRequired, an incomplete initiator list and unknown denies. Any input Decide cannot
// validate yields OutcomeHeld with Valid false and is never releasable or
// passing. A release never edits a verdict: Outcome is computed from verdicts
// alone, and Released is separate. An incomplete initiator list refuses every
// release with initiators_incomplete unless the policy turns the initiator rule
// off.
//
// A deny is a person's signed no. Denies whose distinct people reach the needed
// number stop the change whatever the checks say, and only a release that lists
// them gets past. Outcome stays the checks' answer; Decision.Deny says the
// rest. A subject whose denies are not known never passes.
//
// Signature verification is the caller's job (WebAuthn assertion, nonce
// single-use and expiry against the verifier's clock). The engine checks the
// pure facts about a release: the action binding, signatures' digests, flags,
// timestamps, enrollment delay, key allowlist, approver and initiator rules,
// nonce reuse in its input, and distinct-person quorum.
//
// Every canonicalization or digest failure fails closed: invalid UTF-8 and
// integers outside +/-2^53 are rejected rather than normalized, release
// actions whose digest cannot be computed are refused, and Decision.Passes
// only accepts a valid, complete Decision produced by Decide.
package engine
