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

## Blocking check (AGENTS.md rule 3)
- [ ] Critical design outside the milestone brief: label `needs-abdul` + `critical-design`
- [ ] User experience outside the milestone brief: label `needs-abdul` + `ux`
- [ ] Blocker, or on the always-stop list: label `needs-abdul` + `blocker`
- [ ] None of the above: agents may merge once the PR is ready and the `check`, `e2e` and `e2e-webkit` runs on the exact head have conclusion `success` (GitHub's `main` ruleset requires both `check` and `e2e`; agents also do not merge on a red, missing or cancelled `e2e-webkit`. All three run on every ready PR; `e2e` and `e2e-webkit` pass without a browser when no listed path is touched); a skipped, missing, pending, cancelled or red run is not green (draft pushes run no CI, and the draft-guarded jobs' conditional names (`check-draft-skipped` / `check`, `e2e-draft-skipped` / `e2e`, `e2e-webkit-draft-skipped` / `e2e-webkit`) are not evaluated for a skipped job, so a draft run never reports them)

## Checks
- [ ] Opened as a draft; returned to draft (`gh pr ready --undo`) for fix rounds; marked ready once the code is final, local checks pass and review is ready
- [ ] `make pr-ready PR=<n>` passed on this head and its block is pasted below
- [ ] Nothing sensitive (secrets, business material, internal infrastructure)
- [ ] No bypass of keys, signatures, checks or encryption
- [ ] Security pass done, if labelled `security`
- [ ] UI change: screenshots at 2x and a short recording attached

## Ready for review
Paste the `make pr-ready PR=<n>` block here:
