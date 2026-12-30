# Eval evidence reports

Committed live model evidence belongs here as strict
`m3-seeded-evidence-v1` JSON files named `m3-seeded-<YYYY-MM-DD>.json`
(validated by `internal/eval` `DecodeEvidence(data, ref)`/`LoadEvidence(path,
ref)` against the mandatory trusted `EvidenceReference` from
`SeededEvidenceReference("evals/seeded")`, which fixes the committed 12-case
corpus hash and production `internal/checks/firstcheck/prompt.md` hash with no
new evidence fields; `policy_hash` stays format/secret-checked only; see
[`docs/spec/eval-report.md`](../../docs/spec/eval-report.md) and
[`evals/README.md`](../README.md)).

Committed live evidence: [`m3-seeded-2026-12-30.json`](m3-seeded-2026-12-30.json)
records the M3 done-criterion S-90-5 capped seeded runs on two open-weight
models, `glm-5.3-flash` and `mimo-v2.6-flash` (both 12/12 caught/held, 0
missed/errors, uncapped), with full reports kept local under `.mc/eval/` and
the worker key never committed. M3 is Done and #90 closes. Never commit keys,
base URLs, provider account data, raw provider responses or PR text here, and
never fabricate evidence from fake/fixture runs: `fake`, `fixture` and any
model error, miss or cap are invalid evidence.
