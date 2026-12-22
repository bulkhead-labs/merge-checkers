# Eval evidence reports

Committed live model evidence belongs here as strict
`m3-seeded-evidence-v1` JSON files named `m3-seeded-<YYYY-MM-DD>.json`
(validated by `internal/eval` `DecodeEvidence`/`LoadEvidence`, see
[`docs/spec/eval-report.md`](../../docs/spec/eval-report.md) and
[`evals/README.md`](../README.md)).

No live evidence file is committed yet. The M3 done-criterion S-90-5 run needs
a capped model key and two open-weight model endpoints on the build VM; both
are pending Abdul. Until that run is recorded, M3 stays In progress and #90
stays open. Never commit keys, base URLs, provider account data, raw provider
responses or PR text here, and never fabricate evidence from fake/fixture
runs: `fake`, `fixture` and any model error, miss or cap are invalid evidence.
