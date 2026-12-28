# How work gets done

Every change goes issue → plan → implement → review → iterate → merge. A
person approves one brief per milestone, and otherwise steps in only for what
`AGENTS.md` rule 3 lists, for taste and for the hardware-key test before a
release. The rules are in
[`AGENTS.md`](../AGENTS.md); this page is the detail.

## 1. The issue

Open it from the task template. It holds:

- **Goal:** one or two sentences.
- **Acceptance scenarios** in Given / When / Then. Each scenario gets an id
  (`S-<issue>-<n>`), and the test that proves it carries the same id.
- **Design references:** the sections of `docs/design/` and
  `product.md` it touches.
- **Blocking check:** anything outside the milestone brief, or on the
  always-stop list (see `AGENTS.md` rule 3).
- **Out of scope.**

Put it on the right milestone and label it `task`.

## 2. The plan

The planning agent posts the plan as a comment on the issue:

- the approach in a few lines;
- the files it expects to touch;
- the tests that prove each scenario;
- the design-doc sections that change;
- the blocking check, answered.

If a blocking condition applies, label the issue `needs-abdul`, state the
decision needed with a recommendation, and stop there.

## 3. Implement

A fresh agent gets the issue, the plan, `AGENTS.md` and the design docs. It
writes the code and tests on a branch named `<issue>-<short-slug>`, runs the
checks, and opens the PR from the template **as a draft** (`gh pr create
--draft`). It doesn't review its own work.

Draft PR pushes do not run CI: push freely while local `make check` and
`make build` pass. Before a reviewer starts, run `make pr-ready PR=<n>` on the
exact head: it checks the working tree, head and base conflict, rejects a
negated closing keyword, runs `make check`, `make build` and `make e2e` when a
changed path matches the e2e list, and prints the block to paste into the PR
description. For every
watched doc or screen file whose lines are added or removed, the PR description
needs a `Claims checked` row with what the text now claims and the `path:line`,
Go test name or quoted web test title that shows it (a deleted file or
mode-only change needs no row; a rename needs a row for the new path);
`make pr-ready` only checks that the evidence exists at the head, and prints
the added lines, or the removed lines when the change only removes lines, of a
watched file with no row before any long check. Mark the
PR ready (`gh pr ready`) once the code is final, local `make check` passes
and review is ready; that triggers one full CI run on that head (#268).

## 4. Review

A different fresh agent gets the issue, the diff and the docs. It doesn't see
the implementer's reasoning. It checks:

- **Correctness:** does the code do what the scenarios say, including the
  failure paths?
- **Tests:** does each scenario have a test with its id, and does the test
  fail without the change?
- **Design:** does it match `docs/design/`, and does the PR update the
  doc where it should?
- **No bypass:** nothing skips keys, signatures, checks or encryption.
- **Nothing sensitive:** no secrets, business material or internal
  infrastructure.
- **Security pass,** for PRs labelled `security`: hostile input, injection
  into prompts, authorization on every API and MCP path, crypto use, and
  errors that could turn into a pass.

The `Claims checked` rows are there to be read: the reviewer still judges
whether that evidence proves the claim, since `make pr-ready` only checks that
it exists.

Findings go in a PR comment, each marked blocking or minor.

## 5. Iterate

Each round of fixes goes to a new implementer agent with the findings, then to
a new reviewer. Repeat until the review has no blocking findings. Record each
round in the PR body. If the PR was already marked ready, return it to draft
(`gh pr ready --undo`) before the fix round and push while local checks pass;
mark it ready again once the fix is final, local checks pass and the next
review is ready, so fix pushes spend no CI minutes.

## 6. Merge

Agents squash-merge their own PRs when CI is green on that head (before CI
exists, when `make check` passes locally; before that exists, on the review
alone), the review passes and no blocking label applies. A draft PR is never
merged: mark it ready first so CI runs once on the final head. A skipped run
is not green: GitHub reports a job skipped by its `if:` guard as success, so
the draft-guarded jobs carry a conditional name
(`${{ github.event.pull_request.draft == true && 'check-draft-skipped' || 'check' }}`
and the same with `e2e-draft-skipped` / `e2e`), which GitHub does not evaluate
for a skipped job: a draft run reports some other name and never `check` or
`e2e`, and only a real non-draft run, a push to `main` or a manual run reports
`check` or `e2e`. The `main` ruleset requires both `check` and `e2e`, so a
draft head has no successful `check` or `e2e` and stays blocked; merge only
when the `check` and `e2e` runs on the exact head have conclusion `success`,
never a skipped, missing, pending, cancelled or red run. Both run on every
ready PR, and `e2e` passes without a browser when no listed path is touched
(pushes to `main` stay path-filtered).
A PR labelled `needs-abdul` waits for Abdul. The branch is deleted on merge.
Afterwards, close the issue if the PR didn't, and update the status tables in
`docs/design/` if the PR didn't.

## Labels

These labels and the milestones M1 to M7 already exist on GitHub; add new ones
there, not by renaming these.

| Label | Meaning |
| --- | --- |
| `task` | a unit of work |
| `needs-abdul` | waits for Abdul; never merge with it on |
| `critical-design` | changes architecture, trust boundaries, security code or a product decision |
| `ux` | changes what users see or do |
| `blocker` | needs access, an account, money, a secret, or a decision on an unclear spec |
| `security` | needs the security review pass |

## Where a person comes in

- One brief per milestone, approved before work starts.
- Decisions on `needs-abdul` items.
- Taste: UI PRs carry screenshots at 2x and a short recording.
- A real YubiKey test before each release tag.
- Go or no-go on releases.

## Definition of done

- The scenarios pass, with their ids, in `make check` / `make e2e`.
- The review passed, with any security pass it needed.
- `docs/design/` describes the product as it now is, with no history.
- The issue is closed.
