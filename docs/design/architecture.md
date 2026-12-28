# Architecture and trust boundaries

## Goal

Only the signer can pass the check: it alone holds the GitHub App key, and it posts a pass only for a decision it recomputes itself. Network rules, separate database logins and separate mounts should keep every other service from getting around it.

## How it works today

The diagram shows the target, not today. Caddy, the egress proxy, the internal networks and encrypted secrets in Postgres are not built: services connect directly, and `mc serve` and `mc signer` refuse to listen on anything but loopback.

```
            inbound                       gate host (every network internal)                     outbound
 GitHub webhooks ─┐                                                                          ┌─> GitHub API
                  ├─> Caddy ──> app (API, UI, MCP, webhook receiver) ──┐                     │   (checks, reads)
 People (tailnet)─┘              │ settle                                ├──> egress proxy ───┤
                                 v                                       │   (allowlist per  │
                               signer (holds the App key, posts check) ──┤    service)       ├─> Models
                               worker (runs checks, no GitHub access) ───┤                   │   (open weights,
                               mirror (optional; event log -> S3 WORM) ──┘                   │    Anthropic)
                                                                           └──────────────────┴─> S3 endpoint
                               Postgres (config, event log, encrypted secrets; no route out)   (mirror only)
```

Nothing on the network enforces the last column yet; it says what each service connects to by design of its code.

| Service | Holds | Connects to |
| --- | --- | --- |
| `postgres` | config, events, projections | nothing |
| `app` (`mc serve`) | API, UI, MCP, webhook receiver, doctor and the mirror watcher | GitHub, with read-only tokens the signer mints |
| `worker` | sealed model keys and the least-privilege `mc_worker` database role (run/verdict events, blobs, runs/verdicts, queue DML; no sessions, tokens, people, credentials, invites, proposals, releases, River leader or job delete) | model endpoints directly |
| `signer` | the GitHub App private key, nothing else | Postgres and the GitHub API URL it is configured with |
| `mirror` (optional) | prefix-scoped read+write S3 mirror credentials (`secrets/mirror.sops.yaml`: `GetObject` + required `ListBucket` + `PutObject`/`AbortMultipartUpload`/`ListMultipartUploadParts`, no Delete/retention changes); read-only DB access to events/event_heads and mirror_state | Postgres internally and only the configured S3 endpoint host:443; no inbound listener; no GitHub/model keys |
| `egress` | not built yet | nothing |
| `caddy` (optional, not built yet) | TLS | inbound only |

Said plainly: in v0.1 the signer is a key and process boundary, not yet a
boundary against someone who can write the database. [`product.md`](../product.md)
says the same under "The threat".

The worker connects as `mc_worker` (restricted to `run.recorded`/`verdict.recorded` and
its DML), but database roles have no passwords yet, so any service that
can reach Postgres can connect as any role. `mc_worker` is an application-level restriction that limits
worker mistakes and prepares the boundary, not a full security boundary
against a compromised worker that can authenticate as `mc_app`. A hacked
worker can still record a false pass for a check (the signer does not verify
which process produced a verdict in v0.1), read the whole event log and
add/change queue jobs; jobs carry only identifiers and serve recomputes from
them, and the signer does not check that a policy was approved with keys. It also has
direct `INSERT` on the `runs` and `verdicts` projection tables, so it can add
projection rows with no matching event: that cannot produce a pass, because
combine and the signer decide from verified events, but it can make the sweep
treat a check as done (leaving the PR held) and put false rows in the API
lists built on `ListVerdictsWithRuns`.

### Packages

- `internal/settings/`: non-secret deployment settings roles read from MC_* env

## Not built yet

- The `egress` proxy, the compose stack, Caddy and the gVisor overlay (#151, #152).
- One database login per service, so Postgres accepts each service only as its own role (#152).
- Encrypted runtime secrets in Postgres (#214).
- Signer checks that a policy was approved with keys, through the signed governance record on the same settle path (v0.3).
- An off-host watcher (v0.5).

There is no `egress` service,
compose stack or gVisor overlay yet; they are v0.2. Until they land, services have direct network access and no non-loopback deployment is supported.
