// Package eval implements the local, read-only eval framework for Merge
// Checkers: the seeded malicious-PR corpus, strict eval-config-v1 config,
// rule and LLM check runners through engine.Decide, scripted fake and
// recorded fixture models, untrusted prompt delimiting and verdict-v1
// decoding, deterministic eval-report-v1 JSON and Markdown reports, read-only
// replay over local public open-source git mirrors, deterministic
// eval-baseline-v1 baselines, comparisons and budgets, and capped real-model
// evaluation over the shared internal/models openai-compatible and anthropic
// adapters with structured-output tiers.
//
// Eval is deliberately outside the gate's runtime roles and trust boundary:
// it never opens the gate database, never appends events or policies, never
// calls GitHub, the signer, the API or the release/key path, and is never
// imported by serve, worker, signer or egress paths. Offline fake/fixture
// modes touch local files only and never read secrets or the network. Replay
// runs read-only local git plumbing on mirrors under --mirrors and never
// writes to them. Real mode is driven only by mc eval (cmd/mc loads the
// worker SOPS key through the sealed read path, never env, argv or stdin) and
// sends requests only to the configured HTTPS or loopback OpenAI-compatible
// or Anthropic endpoint, under positive call/cost caps, a rate limiter, a
// per-call timeout, fresh random delimiter tags per request and a 1 MiB
// response cap. Errors and reports never include keys.
package eval
