# Alerts and the watcher

## Goal

The team hears about a held PR, an unhealthy gate or a silent one without having to look.

## How it works today

- **Mirror watcher:** this is a fixed 30-second River periodic job in serve that
  reads only Postgres as `mc_app` (`mirror_state` joined to `event_heads` and
  the first unmirrored event time), evaluates verification failures
  (`verify:<reason>` immediate), consecutive failures (`MC_MIRROR_ALERT_FAILURES`,
  default 3, 1..1000), durable lag (`MC_MIRROR_ALERT_LAG`, default 5m, 1s..24h,
  strictly greater) and inconsistent state (`verify:mirror_state_inconsistent`
  immediate), sends one signed `mirror.lag` webhook per active episode (trigger
  priority verification_failure > consecutive_failures > lag, reset after a
  clean evaluation, retry bounded 30s..5m with the same delivery id until 2xx,
  at-least-once across restarts), and never accesses S3 or holds mirror
  credentials; invalid thresholds log and disable the watcher without failing
  serve or gate paths.
- **Optional mirror watcher alert keys:** the
  existing `secrets/app.sops.yaml` may carry two optional flat encrypted values,
  `alert_webhook_url` and `alert_webhook_secret`, loaded by serve through the
  same SOPS+age path (both present non-empty enables HMAC-SHA256 signed
  `mirror.lag` webhook delivery; both absent keeps log-only mode; partial,
  empty or invalid values warn and disable delivery without failing serve).
  The sender validates HTTPS/loopback-test URLs, refuses userinfo/query/
  fragment/metadata/link-local addresses, follows no redirects or env proxy,
  requires TLS 1.2+, uses a 10s timeout and 4 KiB response drain cap, and clears
  its secret copy.

### Packages

- `internal/alerts/`: narrow stdlib HMAC-SHA256 signed mirror.lag webhook sender (URL policy, no redirect/env proxy, TLS1.2+, 10s timeout, 4KiB drain cap, name/secret clearing)

## Not built yet

- Doctor on a timer and a signed heartbeat webhook, so an outside dead-man's switch notices silence (#165).
- Alert endpoints and signed deliveries stored in Postgres, Slack, and an alerts screen (#165, #166, #167, #168).
- An alert when a connection that must be refused succeeds (#169).
- An off-host watcher (v0.5).
