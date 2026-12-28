# Deployment

## Goal

Self-host is one compose file on one VM (2 vCPU, 4 GB is enough), with every network closed by default: only the egress proxy can reach out and only Caddy can be reached.

## How it works today

There is no image, no base compose file and no egress proxy yet. The stack runs from a checkout with [`mc dev`](local-stack.md#mc-dev), and no deployment off loopback is supported. The one deployable piece is the optional mirror overlay, described in [`mirror.md`](mirror.md#network-and-containers).

## Not built yet

Everything below is the design. The egress proxy and self-test are #151; the image, compose file, gVisor overlay, `mc migrate`, backups and per-service database logins are #152; the nightly runs are #153. Compose must pin the same Postgres major version (18) as the tests.

### Network rules

Every network is `internal: true` except the two edges. The compose file
comments each rule, and the same rules become NetworkPolicies in the managed
tier's Helm chart.

| From | May reach | Through |
| --- | --- | --- |
| `signer` | api.github.com:443 | egress |
| `app` | api.github.com and github.com (sign-in); the alert hosts the team set | egress |
| `worker` | the model endpoints in config | egress |
| `mirror` (optional, #113/#115) | Postgres internally and only the configured S3 endpoint host:443 | egress (Postgres internal; no inbound; compose profile has no published ports) |
| `postgres` | nothing | — |
| the internet | `/webhooks/github` only, on the address the team exposes | caddy |
| the tailnet or loopback | the UI and API (loopback by default) | caddy |

- **The egress proxy** keeps a separate allowlist per source network, resolves
  DNS itself, always refuses metadata/link-local (`169.254.0.0/16`) addresses,
  refuses private addresses unless an explicit RFC1918 allowlist entry names
  them (no SSRF, no DNS rebinding) and refuses plain HTTP.
- **Published ports bind explicit addresses.** Docker's published ports bypass
  ufw; the docs say why.
- **Tested like code.** At boot, on every end-to-end run and in
  `mc doctor --host`, each service tries a connection it must not make. If one
  succeeds, the gate raises an alert. The mirror adds a must-not-connect egress
  self-test and doctor checks for mirror configuration/bucket prerequisites
  (versioning + object lock default retention Compliance) missing or
  unreachable; failures surface through the existing signed-webhook alert as
  Mirror lag (behind, unreachable or failed verification) without blocking the
  gate.

### Containers

- Non-root, distroless static image; read-only root filesystem with a tmpfs
  for `/tmp`; `cap_drop: [ALL]`; `no-new-privileges`; process and memory
  limits; no Docker socket. Postgres gets back only the capabilities its
  entrypoint needs.
- One image, `mc`, pinned by digest, signed with cosign, with an SBOM and build
  provenance. Postgres pinned by digest.
- `/dev/tpmrm0` is passed only to services that unlock secrets, and only when
  the TPM keyslot is used.

### gVisor, optional

`compose.gvisor.yaml` sets `runtime: runsc` on the worker (and optionally the
app), since the worker reads hostile input. Off by default because teams must
install gVisor on the host; `mc doctor --host` reports whether it's on. CI runs
the end-to-end suite once under gVisor so the option can't rot.

### Install and upkeep

1. Download the compose file and `.env` (deployment settings only).
2. `docker compose run --rm app mc init`: picks keyslots, writes the encrypted
   secrets files, runs the App manifest flow in the browser, enrolls the first
   key.
3. Every repo starts in advisory mode, and init prints the protection review.
   When the team is ready, `mc enforce` prints the commands, a person runs
   them, and `mc enforce` run again confirms.

Upgrades run a one-shot `migrate` service with expand-then-contract
migrations. `mc backup` wraps pg_dump; CI restores a backup on every release.

### Managed tier, later

The managed tier runs this same stack once per customer: its own database, its
own signer with keys in KMS or an HSM, its own network policy. A thin control
plane handles sign-up and SSO and never reads cell data. The product prepares
by keeping deployment settings in env and secrets files, the app and worker stateless, blobs
and keys behind interfaces, and `org_id` everywhere.
