# Releasing a held PR

## Goal

A held PR should be released for one exact commit by the people the policy names, with their keys, on a screen that shows what they sign.

## How it works today

- **What a release signs:** `sha256(JCS({action, org, repo, pr, head, base,
  base_ref, decision, policy_hash, nonce, expires}))`. A person signs it in the
  key confirmation on the pull request page, or on the request's own page, the
  link to share; both use the same request and sign the same digest. The
  confirmation says in a sentence what will happen and keeps the exact fields,
  text and digest one click away
  ([web UI](web-ui.md#screens)). The request's own page puts the exact
  signed action fields and Created/Expires in the main column, and a signing
  panel beside them (sticky when the window is wide
  and high enough, below the fields on narrow ones)
  with the quorum, signers by login (credential ids and sequence numbers stay
  in closed Technical details), the exact signed text, the digest, callouts
  and the Sign button; the sign counter is checked (0 means the authenticator
  keeps none). Request states are open, released, expired ("This request
  expired before enough people signed it." with a link back to the pull request) and
  superseded; expiry refetches just after `expires_at`. A 403 adds the fresh
  `explainHold` viewer hint when its `decision_id` matches, a cancelled or
  timed-out prompt says nothing was signed, and a network failure, a 5xx or an
  unreadable answer after the key prompt says the signature could not be
  confirmed and reloads without retrying; nobody can sign again there until a read
  of the request succeeds. Live updates lock while a signing answer is applied, discard
  in-flight answers, never swap what is being signed, and show "This request
  changed. Reload the page before signing." when the digest, display or action
  changes.
- **Release requests and approvals:** `createReleaseRequest` returns
  the exact action fields, digest, defensive display text and
  `approve_url` for a held decision, or the existing current unexpired open
  request so signatures from different requests never add up. A request's
  lifetime is the policy clock `release.request_ttl_seconds` (1..604800,
  default 3600 when omitted or zero, omitted when zero so older policy hashes stay valid). `release.requested` is an app-only fact projected into
  `release_requests`; a request's derived status is `open`, `released`,
  `expired` or `superseded`. Approval requires a browser session and a fresh
  WebAuthn assertion over the stored action digest (never client-supplied),
  verified with the shared `internal/webauthn` verifier against the
  credential's verified state and then checked by the engine precheck
  (policy, approver, initiator/incomplete initiators, synced passkey, AAGUID,
  enrollment delay, user verification, expiry, signature binding); refusal
  rolls back. A successful approval appends exactly one `credential.asserted`
  (purpose `release`, action = decision id, nonce = action nonce) and one
  `release.recorded` with exactly one assertion in one transaction and
  enqueues `decision.combine`. A counter regression is recorded as
  `credential.counter_regression` and refused without changing the counter,
  inserting a nonce or recording a release; replaying an already used
  `(credential, nonce)` is `409 conflict` before verification. The app owns
  `nonce_uses` in the transaction; the signer writes no nonce rows. Expiry is
  action-scoped: an action past `expires` is still fully verified but omitted
  from the engine's counted releases, so it never counts and never poisons
  fresh requests, approvals or combine for the same decision. Quorum
  counts distinct people from the engine result for the exact action (two
  keys of one person count once); a new push, moved base or new policy gives a
  fresh decision and old requests report `superseded`. Once a pass is recorded,
  a new release request is refused, so if the signer no longer honours that
  release (for example it expired before settling), the PR stays held on GitHub
  while the gate shows it as released, until a new push, base or policy. `api_idempotency`
  records optional `Idempotency-Key` replays/conflicts for create and approve
  without adding events.
- **Release requests and transient idempotency (migrations `00017_release_requests.sql` and `00024_base_ref.sql`):** `release_requests(org_id, release_request_id, decision_id, repo, pr, head_sha, base_sha, base_ref, policy_hash, nonce, expires, created_seq, created_at)` is the rebuildable projection of the app-only `release.requested` fact, written in the same transaction and rebuilt byte for byte by `events.Replay`; `mc_app` has SELECT/INSERT and `mc_signer` has SELECT only. `api_idempotency(org_id, operation, idempotency_key, request_hash, resource_id, created_at)` is a named non-projection operational exception, like `blobs` and enrollment invites: it records optional `Idempotency-Key` replays and conflicts for release request create/approve, `mc_app` has SELECT/INSERT only, no role gets UPDATE or DELETE, and `mc_signer` gets nothing.

- **Denying a PR:** a person on the release list denies a PR with their key and a
  reason, in two calls (`beginDeny`, `finishDeny`), whatever its checks say and
  also when the gate has no decision for it yet. The Deny button on the pull request page
  makes the two calls once it has a decision ([web UI](web-ui.md)).
  - Who may: people in `release.approvers`, with one of their own keys that the
    release rules accept now (synced passkeys, listed key models, waiting time).
    The initiator rule doesn't apply, because a deny only stops a change: authors
    can deny their own PR, also when the authors aren't all known.
  - `beginDeny` builds the action for the PR's latest commit and returns the text
    and digest to sign. It writes nothing. The begun deny lives in the app's
    memory for 5 minutes, one per session, so a restart loses it and the person
    starts again. A person keeps at most 16 over all their sessions; one more
    drops their own oldest, never another person's.
  - `finishDeny` takes only the signature. It checks the person, the list, the
    rules and the key again under the org lock, and writes `credential.asserted`,
    `deny.recorded` and the `deny.apply` job in one transaction, or nothing. The
    first attempt uses up the begun deny. A push in between is fine, because a
    deny covers every commit of the PR; a rules change is a `conflict`.
  - The same person can't deny a PR again while their deny isn't overruled. While at
    least 64 of a person's denies for one commit stand, from all the PRs on it, they
    can't sign another for it. More than 64 can stand once the base or the rules
    change, because denies that a release had overruled can stand again. The limit is each person's own: other people's denies,
    and PRs that others push to the commit, never use it up. Whoever reaches it
    already counts as denying the commit. The commit itself has no limit, and a
    release lists and overrules every deny on it.
  - A deny doesn't undo a merge, and the gate doesn't know whether the PR has
    merged.
- **Denied PRs:** a release request lists every deny on the commit, from any PR
  that has pointed at it, also when they are too few to stop it. The ids are
  `overrules` in the signed action, and the display text and the request view
  show them, with who denied and why. An ordinary release has no `overrules`
  and signs the same bytes as before denies existed.
  - A PR whose checks passed can be released once a deny stops it, also before
    `decision.combine` has recorded the deny. A decision that still passes can't.
  - A deny made after the request was created isn't on it, so the request turns
    `superseded`, nobody can sign it, and the next `createReleaseRequest` makes
    a new one. Signatures don't carry over. A request that has released stays
    `released` until denies stop the commit again.
  - Who may sign doesn't change: the initiator rule and the "authors unknown"
    refusal hold for a denied PR too.
  - A release that overruled a deny keeps counting after its request expires or
    its key is revoked, but only if the pass was recorded before that. The reads
    (`listPRs`, `explainHold`, `getReleaseRequest`) treat an ordinary release the
    same way.
  - A deny that can't be verified fails these reads and calls with
    `chain_invalid`.

  The rules are in [checks and engine](checks-and-engine.md) and
  [the signer](signer.md).

### Packages

- `internal/release/`: release requests, and the approval check the app and the signer share

## Not built yet

- Reading a PR after the key of a release that no recorded pass counts was revoked (a request with too few signatures, or a pass not recorded yet): `explainHold` and the release request answer `chain_invalid` although nothing was altered (#287).
- Following a renamed repository: a deny stays with the repository name it was signed for.
- Releasing a commit that is denied again after the key of an earlier release was revoked: that release can't be verified any more, so the check shows `Error` until a new push. Lists and the PR and decision reads say the commit is denied; `explainHold` and the release request answer `chain_invalid`. `needs_release` and the list can miss such a PR, because its recorded decision still says it passed.
- Showing a release the signer no longer honours as held again, and letting people release it again (#192, #286).

- Counting pushers as initiators (#196).
- A minimum wait before a privileged change can be released (#197).
