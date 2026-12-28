Closes #

## Design
Files in `docs/design/` this relates to:

- [ ] `docs/design/` updated in place (design or status; no change-log rows), or no change needed because:

## Plan
Link to the plan comment on the issue:

## Implementation
Implementer agent (fresh session), and what it did:

## Review
| Round | Reviewer (fresh session) | Blocking findings | Resolved by |
| --- | --- | --- | --- |
| 1 | | | |

## Tests
Scenario ids and the tests that prove them:

## Claims checked
For each watched file whose lines are added or removed (`README.md`, `docs/product.md`, `docs/design/**`, `docs/runbooks/**`, `web/src/screens/**` except tests, `internal/play/narrate.go`), one row saying what the text now claims and the existing code or test that shows it at this head: a `path:line`, a Go test function name, or a quoted web test title. A deleted file or mode-only change needs no row; a rename needs a row for the new path. Start each table row with `|`, separate several pieces of evidence with `;`, and escape a `|` inside a cell as `\|`. `make pr-ready` checks that every cited path, line and test exists; it does not judge whether the evidence proves the claim.

| File | What the text now claims | Evidence |
| --- | --- | --- |

## Blocking check (AGENTS.md rule 3)
- [ ] Critical design outside the milestone brief: label `needs-abdul` + `critical-design`
- [ ] User experience outside the milestone brief: label `needs-abdul` + `ux`
- [ ] Blocker, or on the always-stop list: label `needs-abdul` + `blocker`
- [ ] None of the above: agents may merge once the PR is ready and the `check` and `e2e` runs on the exact head have conclusion `success` (GitHub's `main` ruleset requires both `check` and `e2e`; `e2e` runs on every ready PR and passes without a browser when no listed path is touched); a skipped, missing, pending, cancelled or red run is not green (draft pushes run no CI, and the draft-guarded jobs' conditional name (`check-draft-skipped` / `check`) is not evaluated for a skipped job, so a draft run never reports `check`)

## Checks
- [ ] Opened as a draft; returned to draft (`gh pr ready --undo`) for fix rounds; marked ready once the code is final, local checks pass and review is ready
- [ ] `make pr-ready PR=<n>` passed on this head and its block is pasted below
- [ ] Nothing sensitive (secrets, business material, internal infrastructure)
- [ ] No bypass of keys, signatures, checks or encryption
- [ ] Security pass done, if labelled `security`
- [ ] UI change: screenshots at 2x and a short recording attached

## Ready for review
Paste the `make pr-ready PR=<n>` block here:
