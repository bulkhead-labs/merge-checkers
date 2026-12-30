# Merge Checkers: technical design

This folder is the canonical technical design. It says what we want, how it works today and what is not built yet. Product decisions are in [`product.md`](../product.md); exact contracts are in [`docs/spec/`](../spec/).

## Overall goal

A required GitHub check that only the team's own gate can pass. Rules and models judge every PR, a PR they hold is released only with passkeys or hardware keys, and every decision can be recomputed from a tamper-evident log. The gate runs on the team's own machine.

## Areas

Read the area you are changing, and edit only that file. Change a row here only when its status word changes.

| Area | Status |
| --- | --- |
| [Stack and repo layout](stack.md) | In progress |
| [Architecture and trust boundaries](architecture.md) | In progress |
| [The signer](signer.md) | In progress |
| [Ingest and the reconciler](ingest.md) | In progress |
| [From a PR to a decision](flow.md) | In progress |
| [Checks and the engine](checks-and-engine.md) | In progress |
| [Data model and the event log](event-log.md) | In progress |
| [Alerts and the watcher](alerts.md) | In progress |
| [The off-host event-log mirror](mirror.md) | In progress |
| [The HTTP API](api.md) | In progress |
| [MCP](mcp.md) | In progress |
| [People, permissions and sign-in](access.md) | In progress |
| [The web UI](web-ui.md) | In progress |
| [GitHub](github.md) | In progress |
| [Onboarding](onboarding.md) | In progress |
| [ghfake, the local GitHub](ghfake.md) | In progress |
| [doctor](doctor.md) | In progress |
| [Keys](keys.md) | In progress |
| [Enrollment and attestation](enrollment.md) | In progress |
| [Releasing a held PR](releases.md) | In progress |
| [Settings proposals and the policy diff](proposals.md) | In progress |
| [Model providers](models.md) | Done |
| [Evals](evals.md) | Done |
| [Secrets and boot](secrets.md) | In progress |
| [Deployment](deployment.md) | In progress |
| [The local stack](local-stack.md) | In progress |
| [`mc demo` and `mc play`](playground.md) | In progress |
| [Build pipeline and CI](build-and-ci.md) | In progress |

Status values: Planned, In progress, Done, Deviated (the area file says how).

## Milestones

v0.1 is the complete product running locally on the fake GitHub (M1-M3 and
MCP); M4, M5, M7 and the Slack alerts in M6 are v0.2, run it for real.

| # | Milestone | Done when | Status |
| --- | --- | --- | --- |
| M1 | Walking skeleton | a PR touching `.github/workflows` is held on ghfake and its merge is refused | Done |
| M2 | Keys | a held PR is released with a key for one commit, and a new push holds it again | Done |
| M3 | Model checks | the seeded set is held on two open-weight models | Done |
| M4 | Secrets and deploy | a fresh VM reaches advisory mode in 10 minutes, the self-test passes, and no secret is in plaintext | In progress |
| M5 | Real GitHub | the nightly run passes on a live test organization and reports parity | In progress |
| M6 | Alerts and MCP | an agent fixes a doctor finding through MCP, and its settings change waits for a key | In progress |
| M7 | Dogfood and launch | it gates Bulkhead's repos and holds every seeded PR | Planned |

## How to write an area file

Every area file has the same three sections, in this order:

- **Goal:** what we want, in one or two sentences.
- **How it works today:** only what the code does now, with the reason where it isn't obvious.
- **Not built yet:** what is missing, with an issue number when there is one.

Edit the text in place. Don't add dates, change-log rows or "built in" notes, and keep issue numbers in "Not built yet". Git, issues and PRs hold the history.
