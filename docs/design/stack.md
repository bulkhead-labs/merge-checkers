# Stack and repo layout

## Goal

One Go binary, `mc`, runs every server role and the CLI; the UI is a React SPA built into it; Postgres holds everything. This should keep the gate's own supply chain small: one signed image, a small dependency tree, and crypto from the standard library where it can be.

## How it works today

### Layers

| Layer | Choice | Why |
| --- | --- | --- |
| Server and CLI | Go; one binary with roles `serve`, `worker`, `signer`, `egress` and optional `mirror`, and commands `mirror` (env-only optional role), `init`, `enforce`, `doctor`, `eval`, `models probe`, `mcp`, `unseal`, `secrets`, `migrate`, `backup`, `audit verify` (with `--mirror`), `token`, `demo`, `dev`, `play`, `version`; `egress`, `unseal`, `migrate` and `backup` are registered and answer "not implemented" | One static binary to ship; agents write Go well and the compiler catches what tests miss |
| UI | React + TypeScript (Vite), built with `make web`, embedded with `go:embed` | Talks only to the public API through a generated client |
| Contract | OpenAPI 3.1 in `api/openapi.yaml`, written first; oapi-codegen (Go), openapi-typescript (UI) | One source of truth for UI, CLI, MCP and agents |
| Database | Postgres; sqlc for typed queries, goose for migrations | Needed for the managed tier anyway; the queue lives in it too |
| Queue | River (Postgres) | No Redis |
| Libraries | go-github, go-webauthn (registration in the app and the test cross-check; assertions are verified by the stdlib `internal/webauthn`), anthropic-sdk-go, the MCP Go SDK `v1.3.1` (MIT), getsops/sops, filippo.io/age, golang.org/x/text; parquet-go `v0.34.0` (Apache-2.0, pure Go, no cgo, zstd via `klauspost/compress`) for the optional event-log mirror's `mc-event-mirror-v1` Parquet segments | Official or mature; no second runtime; x/text provides Unicode NFKC and case folding for path rules; pinned Parquet writer reviewed for license, no-cgo and deterministic byte-for-byte output |
| Tests | Go tests, property tests on the engine, Playwright (TypeScript) | Playwright drives the virtual authenticator |

Given up: two languages instead of one. npm is used only to build the UI
and run the browser tests, never at runtime. OpenAI-compatible model endpoints use our own small HTTP
client in `internal/models`, not a vendor SDK. We don't build on PR-Agent: our LLM check is only a prompt, a
model and a schema, and PR-Agent would bring Python into the trust boundary.

sqlc is run through `go run
github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1`, pinned in the Makefile and verified
by sumdb, so the build needs no cgo; its generated output lives in
`internal/store/queries` and `make check` fails on drift. oapi-codegen v2.9.0
is run the same way through `go run` (`make api-gen`), generating the
`std-http-server`, models and client into `internal/api/apigen/apigen.gen.go`;
`make api-check` fails on drift. Goose v3.30.2 is a library dependency
(`db/migrations` is embedded). River v0.51.3 runs on Postgres (`riverpgxv5`);
its schema ships as goose migrations `00006_river_001.sql`–`00013_river_008.sql`
(one per River schema version so each migration is atomic and the enum change
commits before later use), generated from the pinned module's `rivermigrate`
SQL (MPL-2.0; licence text in `db/migrations/LICENSE-River.txt`) with a drift
test in `internal/queue`.

### Top-level directories

| Path | Holds |
| --- | --- |
| `cmd/mc/` | the one binary: all roles and the CLI |
| `internal/` | the Go packages; each area file lists its own under "Packages" |
| `api/`, `db/` | the OpenAPI contract, goose migrations and sqlc queries |
| `web/`, `e2e/` | the UI, and the browser, real-stack and mirror end-to-end tests |
| `evals/` | the seeded corpus, replay manifests, configs and committed evidence |
| `deploy/`, `docs/`, `scripts/` | compose overlays and policies, documents, developer scripts |
| `.mc/` | gitignored per-task state: test clusters, dev stacks, logs, sockets, e2e artifacts |

### Packages

- `cmd/mc/`: one binary: all roles and the CLI
- `internal/tools/`: small build/test helpers (noskip)
- `scripts/`: no-root developer setup, eval-replay-fetch.sh (operator-run public replay fetch helper)

## Not built yet

- A signed, reproducible release image, and `egress`, `unseal`, `migrate` and `backup` (#150, #151, #152).
- `getsops/sops` makes `bin/mc` about 81 MiB (56 MiB stripped). Two choices are open: strip release builds or not, and keep SOPS or read and write its format with `filippo.io/age` and the standard library (#152).
