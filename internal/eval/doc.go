// Package eval implements the local, read-only eval framework for Merge
// Checkers: the seeded malicious-PR corpus, strict eval-config-v1 config,
// rule and LLM check runners through engine.Decide, scripted fake and
// recorded fixture models, untrusted prompt delimiting and verdict-v1
// decoding, and deterministic eval-report-v1 JSON and Markdown reports.
//
// Eval is deliberately outside the gate's runtime roles and trust boundary:
// it never opens the gate database, never appends events or policies, never
// calls GitHub, the signer, the API or the network, never reads or writes
// secrets, and is never imported by serve, worker, signer or egress paths.
// PR 1 is offline only (fake and fixture models); replay, baselines and
// capped real-model mode land in later PRs of #71.
package eval
