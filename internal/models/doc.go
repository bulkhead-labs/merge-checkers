// Package models is the narrow model-client seam shared by eval real mode
// (#71 PR 3) and the M3 production model-check work.
//
// It defines only what both callers need:
//
//   - Client, the one-method model call interface;
//   - Request, Response and Usage, the transport-neutral call shapes;
//   - an OpenAI-compatible chat-completions client with strict response
//     validation, a 1 MiB response cap, no redirects and an injectable API key;
//   - ValidateBaseURL, which allows HTTPS endpoints and plain HTTP only for
//     localhost or loopback addresses; and
//   - Price and CostMicros, the shared integer micro-dollar cost helper.
//
// It deliberately does not know about secrets, SOPS, eval policy, prompts,
// verdict-v1, retries, rate or cost caps. Callers own key loading (cmd/mc
// reads the key from the worker SOPS file through internal/secrets/sopsage),
// budgets and retries (eval for mc eval; M3's production check runner later).
//
// M3 will add the Anthropic adapter, the capability probe, production
// prompt/check wiring and the fake HTTP model server on top of this seam. No
// runtime role imports this package yet, and nothing here reads environment
// variables or falls back to a key from the environment, argv or stdin.
package models
