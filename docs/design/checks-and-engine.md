# Checks and the engine

## Goal

A pure function turns a policy, the verdicts and the releases into a decision, so the app and the signer always agree. Anything unclear should hold the PR.

## How it works today

### Path rules

- **Path rules** read only snapshot paths, both sides of every change, and
  normalize path tricks (git quoting, repeated percent-encoding, look-alike
  slashes and backslashes, NFKC, case folding, invisible characters, Windows
  trailing dots and spaces, dot segments and duplicate slashes), over-matching
  rather than under-matching. They return error, never pass, on a truncated
  file list or a malformed entry. A rule check carries an optional
  `rule: {type: "protected_paths", classes: [privileged|sensitive, ...]}`;
  `protected_paths` protects every `class_paths` entry in its sorted selected
  classes, findings name the matching entry, and the oversized-path shortcut
  uses the rule's own prefixes. The registry dispatches rule checks by rule
  type and fails closed on unknown types; a legacy `ci-workflow-edits` check
  without `rule` keeps protecting exactly `.github/workflows`, so old policy
  bytes, hashes and verdicts stay valid, and `rule` is omitted when absent. `engine.ValidatePolicy`
  validates only the `rule` field (known type, sorted sensitive/privileged
  classes, at least one path in the chosen classes, no rule on an LLM check)
  so stored policies still load; `checks.ValidateNewPolicy` runs only for
  newly proposed or first-seeded policies and additionally refuses path-matcher
  traps (`deploy.`, `straße`), rule checks with no implementation, and more
  than 256 class paths. Ingest supplies `Complete` and symlinks under every
  policy protected prefix (all `class_paths` plus the legacy
  `.github/workflows` default when that legacy check is present) in the base
  and head trees, which rules follow into protected paths; it walks base/head
  trees component by component to each protected prefix using pathrule's
  shared `SegmentKey` normalization, follows symlinks inside the repo with a
  40-hop and link-count cap, records symlinks under the prefixes, and stores
  targets byte-for-byte. Protected paths are matched literally: a wildcard such as
  `deploy/*` is accepted but protects only a path with that exact name.

### The engine

- **The engine** is a pure function, `Decide(policy, verdicts, releases,
  subject)`, with property tests and no clock. The subject is the fourth input
  because the change class, the PR's people and the decision key are inputs,
  never lookups. Outcome is computed from verdicts only: any error holds; a
  deny reaching the hold threshold holds, and deny wins over pass; approval
  waits for every check's verdict, advisory included; a pass reaching the pass
  threshold approves; anything else needs a person. A release is separate and
  never edits a verdict, and GitHub sees a pass only when `Decision.Passes()`.
  Zero values are the strict ones (held, error, required, initiator rule on,
  initiator list incomplete, hardware keys only); invalid input holds and
  can't be released. Every hash
  or digest failure fails closed: invalid UTF-8 is rejected rather than
  replaced by U+FFFD, integers outside ±2^53 are invalid, a release whose
  action digest cannot be computed is refused (`invalid_action`), and a
  signature with invalid UTF-8 or out-of-range numeric fields is refused
  (`invalid_signature`). `Decision.Passes()` accepts only a valid, complete
  decision produced by `Decide`; an unmarshaled or hand-built `Decision`
  cannot claim a pass. The app and the signer import the same package, so
  they can't disagree.
- **An AI check's summary decides nothing.** An AI check's answer also carries a
  short explanation of the change. `checkrun` builds the check's
  `engine.Verdict` from the outcome alone, and that type has no field for the
  text, so `Decide` never sees it. The signer doesn't load it, and no release or
  deny action contains it. A missing or unusable summary changes no verdict.
  A summary that breaks the answer's JSON, or that is an array or object, makes
  the whole answer invalid. That answer is thrown away, even if its verdict was
  a deny, and the model is asked once more. The second answer counts, so the
  check can pass if that answer is a valid pass; if it is invalid too, the check
  holds. The verdict always comes from one whole answer of the model, never from
  the summary's text ([`models.md`](models.md), "Whole answers only").
- **Denies:** the subject also carries the verified denies on the commit
  (`Subject.Denies`: deny id, person and the number of people needed) and
  whether they are known. A deny never changes the outcome, which comes from the
  checks alone. When the distinct people who denied reach the number needed, the
  decision has the reason `person_denied` and can't pass, even if every check
  passed, unless a counted release overrules the denies. Denies below the number
  change nothing. A subject whose denies are not known is invalid
  (`denies_unknown`) and never passes: `facts.NewSubject` treats a nil list as
  not known. `Decision.Deny` says which case applies: `none`, `below`, `stops`
  or `overruled`, and the zero value `unknown` never passes.
- **How many people it takes to deny:** `release.denies_required`, from 1 (the
  default when omitted, and omitted from the stored policy then) to the number of
  approvers. Each deny carries the lowest number any policy has asked for since
  just before it was signed, so raising the number later never frees a denied PR.
- **Overruling a deny:** a release action may list deny ids in `overrules` (sorted,
  joined by commas, omitted when empty). A release counts only if every id it
  lists is a deny on this commit and the denies it leaves out don't reach the
  number needed; otherwise it is refused with `deny_not_overruled`. So a release
  signed before a deny can't overrule it.
- **What the engine checks (pure):** the action binding (`action == release`,
  org, repo, PR, head, base and policy hash equal the decision key, decision id
  matches); a non-empty nonce not shared with a release for a different action
  in its input; per signature, the digest equals the action digest,
  `usable_after <= signed_at <= expires` (enrollment delay and expiry judged at
  signing time), `signed_at` at or after the latest verdict (the releaser saw
  the complete decision), user verification, backup-eligible refused unless
  policy allows synced passkeys, the AAGUID allowlist (membership only: a
  listed AAGUID passes, a non-empty allowlist refuses unlisted AAGUIDs, and an
  empty allowlist allows any AAGUID subject to the backup-flag policy; offline
  MDS3 attestation is an enrollment-time gate, while the engine and signer check membership only), approver membership,
  the initiator rule unless the team turns it off (which refuses every release
  with `initiators_incomplete` when the snapshot's initiator list is
  incomplete); and enough distinct people, where two keys of one person count
  once. Signatures from different releases never add up. A new push, moved
  base or new policy version is a fresh decision the old release does not
  cover. Reinstalling a historical policy hash (A→B→A) restores the exact
  decision key for that policy hash, so an existing unexpired release under A
  verifies and counts again once A is current, while it is superseded and
  refused while another policy is current.
- The default pass threshold is the total required weight.
- Advisory checks carry no weight, but their errors hold the PR and approval waits for them.
- If one check has two verdicts, the most severe one counts.
- A threshold that can't be reached, or a release quorum that can't be met, makes the policy invalid.
- Releases are ordered by comparing every field, so the order never depends on input order.
- An empty `class_paths` is left out of the stored policy, so older policy hashes stay valid.

### Packages

- `internal/engine/`: Decide(): pure function, shared by app and signer
- `internal/{facts,changeclass}`: decision fact loader and pure path-to-class mapper
- `internal/checks/`: check registry, path rules, first policy; modelinput/ shared model-input manifest/blob loader and sanitizer used by checkrun

## Not built yet

- Warnings about who denied, for example a denier who is not a known reviewer of the code (#368).
- The wider default list of privileged paths (CODEOWNERS, lockfiles, deploy config, composite actions), `**/name` matching, the bot and agent rule, the sole-approver outcome and the minimum wait (#197).
- Refusing or supporting wildcards in protected paths (#219).
- A minimum-wait clock and protected branches as policy fields. The release request lifetime and the governance delays are policy fields already.
