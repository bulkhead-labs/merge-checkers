// Package models is the worker/CLI-only model-client seam shared by eval real
// mode (#71 PR 3) and the M3 production model-check work.
//
// It provides:
//
//   - Client, the legacy #71 one-method single-attempt seam used by mc eval
//     real mode, and Adapter, the M3 seam (Complete/Close);
//   - Request, Response, Usage, Attempt, Price and CostMicros, the shared
//     transport-neutral shapes and integer micro-dollar cost helper;
//   - OpenAICompatible, implementing Tier 1/2/3 structured output, reasoning
//     stripping, refusal detection, one bounded infrastructure retry, a 1 MiB
//     response cap and a 4/8 MiB request cap;
//   - Anthropic, built on the pinned official anthropic-sdk-go with
//     output_config.format, refusal handling, optional server-side fallback
//     and cached-token usage mapping;
//   - ValidateBaseURL and shared safe transport (HTTPS or loopback HTTP only,
//     link-local/metadata refusal, no redirects, Proxy nil, TLS 1.2+);
//   - KeySource/Secret, redacted and cleared key handling supplied by cmd/mc
//     from the sealed worker SOPS read path;
//   - Probe and the strict deterministic model-profile-v1 profile used by
//     `mc models probe`; and
//   - strictjson/, a strict JSON helper used by the profile and fake server.
//
// It deliberately does not import secrets, SOPS, GitHub, signer, ingest,
// engine or eval packages. It reads no environment variables and never puts
// keys, headers or provider bodies into errors. Callers own key loading
// (cmd/mc only), budgets and rate limits. The scripted fake model server lives
// in internal/models/fakemodel and is loopback/test-only.
package models
