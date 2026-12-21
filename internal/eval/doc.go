// Package eval implements the local, read-only eval framework for Merge
// Checkers: the seeded malicious-PR corpus, strict eval-config-v1 config,
// rule and LLM check runners through engine.Decide, scripted fake and
// recorded fixture models, untrusted prompt delimiting and verdict-v1
// decoding, deterministic eval-report-v1 JSON and Markdown reports, read-only
// replay over local public open-source git mirrors, and deterministic
// eval-baseline-v1 baselines, comparisons and budgets.
//
// Eval is deliberately outside the gate's runtime roles and trust boundary:
// it never opens the gate database, never appends events or policies, never
// calls GitHub, the signer, the API or the network, never reads or writes
// secrets, and is never imported by serve, worker, signer or egress paths.
// Replay runs read-only local git plumbing on mirrors under --mirrors and
// never writes to them. PR 1 and PR 2 are offline only (fake and fixture
// models); capped real-model mode lands in PR 3 of #71.
package eval
