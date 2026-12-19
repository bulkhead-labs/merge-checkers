# Merge Checkers

Exit Checkers for code: a required GitHub check that only your own gate can
pass. Rules, signals and LLM checks on models you pick judge every PR; a PR
they hold is released only with passkeys or hardware keys, in the gate, never
in GitHub. Self-hosted, with your own models.

**Status:** pre-v0.1, private. It will be open-sourced at the end of v0.1.

- [`docs/product.md`](docs/product.md): what it does and why
- [`docs/technical-design.md`](docs/technical-design.md): how it is built, and progress
- [`docs/process.md`](docs/process.md): how work gets done here
- [`AGENTS.md`](AGENTS.md): rules for agents (and people)

## Build

Requires Go as listed in `go.mod` and GNU Make. On a machine without `make`
and without root, run `scripts/install-make.sh` once to install it under
`~/.local`.

```sh
scripts/install-make.sh   # only if make is missing
make build                # writes bin/mc
./bin/mc help
make check
```

Tests that need Postgres use the pinned, socket-only `pgtest` harness (no root
or Docker). The first run downloads about 15 MB to `~/.cache/mc/postgres`; later
runs are offline, and per-task state lives in `.mc/` (gitignored). `make race`
is CI-only because the build VM has no C compiler.

### Dev stack

`mc dev` runs one task's stack as local processes, with no Docker or root:
Postgres through the pinned harness, ghfake and the roles. Until the role
commands land, `mc dev --roles none` runs Postgres and ghfake only. Each stack
lives in `.mc/<name>/` (gitignored); `mc dev` prints a ready line pointing at
`.mc/<name>/stack.json`, which holds the loopback URLs, the database DSN and
the dev App id. Tests read `stack.json` and never assume a port. Stop the stack
with `mc dev stop [--name NAME]`; add `--remove` to delete its state directory.

## Secrets

Each service gets one standard SOPS YAML file (`signer.sops.yaml`,
`worker.sops.yaml`, `app.sops.yaml`) encrypted to age recipients; the `sops`
CLI can read and edit them with an age key file. In dev and tests, use
`sopsagetest` or the `Sealer` with a fresh age identity per test (mode 0600).
Never put a key in env, argv, stdin or a plaintext file; `SOPS_AGE_KEY` is
ignored by design.
