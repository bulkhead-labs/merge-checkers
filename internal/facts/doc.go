// Package facts loads the event-log facts the signer and app read, and holds
// the strict decoders and validators for them. Decision facts (policy.version,
// pr.snapshot, verdict.recorded and release.recorded) are specified in
// docs/spec/decision-events.md; key facts (gate.rp_configured, person.*,
// credential.* and session.*) are specified in docs/spec/key-events.md.
package facts
