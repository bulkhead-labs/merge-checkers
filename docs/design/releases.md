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

- **Denied PRs:** a release may list the denies it overrules (`overrules` in the
  signed action), and the engine and the signer accept it. Release requests don't
  list any yet, so while denies stop the commit the gate offers no release and
  refuses new requests and approvals with `invalid_state`. A release that
  overruled a deny keeps counting after its request expires or its key is
  revoked, but only if the pass was recorded before that. The rules are in
  [checks and engine](checks-and-engine.md) and [the signer](signer.md).

### Packages

- `internal/release/`: release requests, and the approval check the app and the signer share

## Not built yet

- Denying a PR and overruling a deny through the API and the gate (#386), and the Deny button (#365). The engine, the flow and the signer enforce any deny in the log, but nothing in the product writes one.
- Following a renamed repository: a deny stays with the repository name it was signed for.
- Releasing a commit that is denied again after the key of an earlier release was revoked: that release can't be verified any more, so the check shows `Error` until a new push.
- Showing a release the signer no longer honours as held again, and letting people release it again (#192, #286).

- Counting pushers as initiators (#196).
- A minimum wait before a privileged change can be released (#197).
