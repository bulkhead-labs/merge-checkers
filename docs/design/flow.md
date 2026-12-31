# From a PR to a decision

## Goal

One pass takes a PR from ingest through one run per check to a combined decision and a settled check on GitHub. It must survive a crash at any step without losing or doubling work.

## How it works today

- **Transactional outbox on River (Postgres).** Every step appends its
    events, writes its projections and inserts the next job in one
    transaction. The live `events.Log` carries a `pr.input` enqueuer (only on
    the live log, never on `Replay`) that inserts `decision.open`. Serve's
    `decide` queue runs `decision.open`, `decision.combine` and `deny.apply`; the `checks`
    queue runs `check.run` in the worker; the `settle` queue runs `settle` in
    serve; `runs.sweep` is periodic in serve. Job args carry identifiers and
    the org only, never secrets, outcomes or snapshots. Critical flow jobs
    (`decision.open`, `decision.combine`, `deny.apply`, `settle`) allow 20 attempts with the
    queue's bounded exponential backoff (1s base doubling to a 5-minute cap);
    `check.run` keeps its 2-attempt budget. For the 20-attempt plans the 19
    retry delays add up to about 58.5 minutes (511s plus 10 x 300s), plus
    attempt time, before discard. Their River uniqueness is by args
    over pending states only (`available`, `pending`, `running`, `scheduled`,
    `retryable`), so a discarded job can be re-enqueued while duplicate
    pending work still coalesces.
  - **`decision.open`** locks the org head, loads the latest policy, snapshot
    and `pr.input` with the strict `facts` loaders, computes the key, decision
    id (including the snapshot `base_ref`) and change class, and appends
    `decision.opened` once; its projector inserts the `decisions` row and the
    unique index `(org_id, repo, head_sha, base_sha, base_ref, policy_hash)`
    refuses a second decision for the key. Before opening a new decision it also verifies that
    the manifest blob for the latest `pr.input` was built for the current
    policy, reading the blob through the same open transaction (never a second
    pool connection while holding the org head lock, so a burst of opens on a
    small pool cannot deadlock); if the input predates a policy change it
    records nothing and lets the reconciler re-ingest open PRs for the new
    policy, so `decision.opened` never pins an input built for an old policy. It inserts one `check.run`
    per policy check, unique by args while pending and backed by the
    deterministic run id, the unique `(org_id, decision_id, check_id)` verdict
    row and the worker's completed-verdict no-op, so a discarded check can be
    re-enqueued without producing a second verdict. Replaying `decision.open`
    for an existing unrecorded decision skips checks that already have a
    verdict or an existing pending/completed `check.run` job, so a replay
    racing a completing check cannot enqueue a redundant job after the
    pending-only unique slot is freed. Missing policy or snapshot
    records nothing (no decision, so the required check stays missing). Before
    any of that, in a transaction of its own, it enqueues `deny.apply` when the
    commit has a deny, or when its denies or the snapshot can't be verified:
    another PR may already have a success on that commit, and nothing that keeps
    the decision from opening may lose the job. An org without denies costs one
    lookup. If the PR moves between the two transactions, it starts again.
  - **`check.run`** loads the decision and the exact snapshot event by
    `snapshot_seq` (re-verifying hash, writer and strict payload), loads the
    decision's policy by hash, dispatches rule checks to the registry's runner
    over the snapshot and `kind: "llm"` checks to the injected
    `checks.ModelRunner` (`internal/checks/modelcheck` wired in `mc worker`)
    after verifying the input manifest/blobs through shared
    `internal/checks/modelinput` and enforcing
    rate/spend caps,
    stores the raw output blob and appends `run.recorded` and
    `verdict.recorded` (kind `pass`, `deny`, `grey` or `error`; `at` is the
    log clock in Unix seconds) plus `decision.combine` in one transaction. A
    rule outcome not recognised (including empty) is an `error` verdict
    (`invalid_outcome`); an unregistered rule is `no_implementation`; a
    missing LLM runner is `model_runner_unavailable`; a panic is
    `check_panic`; a rule's or model's own `error` is a verdict and is never
    retried. An infrastructure fault (runner error, database or blob failure)
    returns to River for one retry (`MaxAttempts = 2`); on attempt 2 it
    records an `infra_fault` error verdict and completes. Error never passes
    and a missing verdict never passes. LLM runs record provider/model,
    summed cost/tokens/attempts and the `llm-run-output-v1` output digest; the
    input contract and error codes are in [`docs/spec/model-checks.md`](../spec/model-checks.md).
  - **`decision.combine`** loads the decision with the same `facts.LoadInput`
    the signer uses, verifies app-side `release.recorded` facts with the
    shared `internal/release.Verify` (failing closed on any verifier or fact
    error) and recomputes with `engine.Decide` including the verified releases.
    It appends `decision.recorded` on the first record when the decision is
    settleable (complete, held or stopped by denies), and later only when a release flips
    `Passes()` from false to true (the outcome stays the same), when denies
    start or stop holding the commit, or when the checks on a stopped commit give
    another result. When a check holds the commit before the others finish, their verdicts
    add no record, so that record keeps `complete: false`; for such a record the API
    works out `complete` from the verdicts at each read. Only a deny takes a recorded pass away; any other
    recomputation that no longer passes is an error. It takes the org head lock
    before it reads, so a deny or release can't land between reading and
    recording. Otherwise equal `Passes()` is a no-op; a stale
    decision (newer policy, head, base or base_ref) is a no-op. It enqueues `settle` only
    on the first record or on such a change, with an app-only `passes` discriminator
    in `SettleArgs` (unique by args over pending River states, so the held
    `passes:false` and released `passes:true` jobs coexist, repeat combine
    adds none and a discarded settle can be re-enqueued). An approval enqueues
    `decision.combine` with a per-approval
    release trigger argument so a combine job already running cannot swallow
    the approval. Recording `decision.recorded` and enqueueing `settle` happen
    in the same transaction; `decisions.recorded_seq` advances to the newest
    record. The settle carries that record's seq as an app-only trigger, so a
    settle that is already running can't swallow it.
  - **`deny.apply`** applies the denies on one PR to every commit the PR has
    pointed at. A signed deny enqueues it in the transaction that appends
    `deny.recorded`, with a trigger argument per deny so a running job can't
    swallow a second one. Each commit has a transaction of its own, so one that
    fails never holds back the others. For each commit it enqueues:
    - `settle` for every GitHub check on the commit, one per base branch the gate
      has a decision for, whether or not that decision is still current. A check
      is left alone only when the log proves that it is failing, when the denies
      on the commit don't stop it, or when the last success the signer wrote down
      still counts ([the signer](signer.md) says what proves it). It never waits for combine, which may be unable
      to record anything. The one exception is a current decision that verifies
      and passes on its latest facts, because the signer would pass it again; and
    - `decision.combine` for the current decisions, so the record says what the
      check says. The signer may post the same failure twice.

    A row that can't be read is a reason to ask the signer, never a reason to
    stop; only a database that doesn't answer is retried. When a snapshot of the
    denied PR doesn't verify, nobody can tell which commit it named, so every
    commit of the repository whose check isn't known to be failing is handled. `deny.apply`
    decides nothing: combine and the signer each judge the denies again.
  - **`settle`** sends the signer only the eight `SettleTarget` identifiers
    from the decision row (including `base_ref`; the `passes` discriminator
    and the triggers never cross that boundary); 200, 400, 404 and 409 are
    terminal, while network errors and 5xx retry with the bounded exponential
    schedule up to 20 attempts.
    The signer reloads verified facts, recomputes with the shared release
    verifier and maps approved/released to `success` and everything else to
    `failure`, never `neutral`; if its latest `signer.settled` for the
    decision already matches the recomputed
    key/class/outcome/passes/conclusion/reasons, is at or after the latest
    `decision.recorded`, and no later `signer.settled` exists on the same org,
    repository, head SHA and `base_ref` under another decision with a
    different policy hash, it returns that settlement (including
    `check_run_id`; once the org has a deny, a failure must also be the last thing
    the signer wrote about the check) without posting a duplicate check run or appending a
    duplicate event. Duplicate
    retries and recovery re-enqueues therefore converge on one current check
    post and event, a signer that fails after posting but before recording its
    fact is still retried, and another decision under a different policy hash
    (for example one made current by a rollback) that settled the same head
    later cannot make this decision skip a required re-post. Idempotency is
    narrowed to `(org, repo, head, base_ref)`: a later settlement for another
    `base_ref` posts a different per-base check name and neither blocks nor
    replaces this decision. When a check run
    is sent but no `signer.settled` is recorded (GitHub's answer is lost or the
    append fails, including on the fail-closed path), the signer remembers that org/repo/head/base_ref for
    the life of the process and skips the idempotency guard for that key
    until a post is recorded, so the next settle re-posts instead of leaving
    GitHub on the unrecorded failure while the log still shows an older
    success. A signer
    process crash between that post and the failed append, or a retry served
    by another signer replica (not supported in v0.1: only one signer replica
    is allowed until a DB advisory lock replaces the in-process lock), still
    falls back to the guard and fails closed (two faults are required to reach
    it). Once the org has a deny, that memory isn't needed to take a success away,
    because the signer writes `signer.posting` first.
  - **`runs.sweep`** runs every minute in serve as the flow recovery sweep.
    Each phase (`decision.open`, unrecorded, settle, release combine, denies) has its
    own 10-second budget inside the sweep job's 1-minute timeout so a slow
    phase cannot starve later phases. A phase that exhausts its budget returns
    an error that joins any row errors already collected, so the sweep job
    fails instead of hiding it, and later phases still run. The error is stored
    only on the job row (`river_job.errors`): River's own logger is off, so
    nothing reaches the service log;
    the next sweep restarts that phase from the beginning (the denies phase goes
    on where it stopped) and re-scans the
    candidates (already-recovered work is skipped by idempotency), so a
    persistently slow phase leaves an error on every sweep. Candidate queries are
    keyset-paged in 100-row batches (batching bounds rows per query, while the
    phase budget bounds elapsed work); each decision is locked and re-checked
    in its own transaction, errors are joined so one failure does not stop
    later rows or orgs, and every enqueue is idempotent through pending-state
    uniqueness. Blob reads and writes under a transaction (manifest checks in
    `decision.open` and open recovery, and the `run_lost` output blob in the
    sweep) go through that same transaction. The sweep only selects
    decisions whose policy, head, base and base_ref are still current
    (matching `facts.LoadInput`) and re-checks that under the row lock, so
    superseded decisions are skipped and repeated sweeps add no jobs for them:
    - a latest `pr.input`/`pr.snapshot` pair gets `decision.open`
      re-enqueued only when the input was built for the current policy (its
      manifest `policy_hash` matches the current policy and it is either newer
      than the latest `policy.version` or is an older input reinstated by a
      fast A→B→A rollback; both the manifest blob and policy hash are
      re-checked under the org head lock), no decision exists for the current
      key and no pending `decision.open`; inputs built for another policy are
      left to the reconciler, which knows which PRs are open;
    - a current decision without `decision.recorded` gets missing `check.run`
      jobs re-enqueued before `RunDeadline`, and a missing `decision.combine`
      when all checks have verdicts or an early held verdict exists; past
      `RunDeadline` (10 minutes) a check with no verdict and no live
      `check.run` still gets an `error` verdict (`run_lost`, with a matching
      `run.recorded`) and a combine. A decision recorded as stopped by denies
      before its checks finished is handled the same way;
    - a current recorded decision whose latest `signer.settled` at or after
      the latest `decision.recorded` is missing, has the other `passes`
      value, or is followed by a later `signer.settled` on the same org,
      repo, head SHA and base_ref under another decision with a different
      policy hash
      gets `settle` re-enqueued so the per-base check matches the current
      decision (for example when reinstalling a historical policy hash makes
      its existing decision current again); the cross-policy later-settlement
      lookup joins `decisions` on `(org_id, repo, head_sha, base_ref)` (the
      decisions unique index) and finds `signer.settled` events by subject
      instead of scanning and parsing the org's settle events, so recovery
      stays bounded as the org accumulates thousands of settled decisions;
      `hasLaterSettlementOnHeadTx` and the signer's
      `existingCurrentSettlement` guard use the same join; a later settlement
      under the same policy hash or for another `base_ref` is not a rollback
      trigger, so repeated sweeps stay quiet there (each base branch is posted under its own check name). When no such cross-policy later
      settlement exists, the
      sweep still skips the decision if recomputing from the current facts
      shows the recorded `passes` can no longer be produced (for example the
      release approvals that flipped it to pass have all expired or been
      superseded by an action that no longer reaches quorum, so the signer
      would answer held again), until a new push, base or policy changes the
      key (a new release request is refused once the pass is recorded), instead of re-enqueueing a terminal
      no-op every minute. When a cross-policy later settlement does exist,
      settle is enqueued even if the recorded `passes` can no longer be
      produced, so the current policy's held result replaces the other
      policy's check on the head;
    - a current recorded decision with a `release.recorded` event after its
      latest `decision.recorded` whose release combine never completed (for
      example a discarded `release:<seq>` job) gets a recovery
      `decision.combine` with a `recover:release:<seq>` trigger once no
      combine is pending. Completed River jobs are pruned after River's
      completed-job retention period (24h by default), so a release that
      never flips a current decision can be recombined at most about once per
      retention period; and
    - a denied PR, open or closed, goes through the same steps as `deny.apply`
      when a check on one of its commits isn't known to be failing, when a current decision
      on one isn't recorded as stopped, or when one of its rows has a wrong hash.
      One query picks those PRs for a page of 100, so PRs that are already
      stopped everywhere cost no work of their own and add no jobs. The phase
      goes on after the last PR it looked at and then starts over, so every
      denied PR is reached however long the list is or however slow one PR is.
      That position is kept in memory; after a restart it begins at the first
      PR. A deny whose subject can't be read covers every commit of the org whose
      check isn't known to be failing. A PR whose denies are overruled or below
      the number is looked at in every sweep, which adds no jobs; and
    - when a recorded pass has a fact that can't be read or verified, `settle` is
      enqueued until a failure is recorded, and then no more.
    Re-settling is safe because the signer recomputes from verified facts;
    the sweep never appends events itself except the existing `run_lost`
    verdicts, so recovery cannot add duplicate decision or settlement events.
  - **Queue timeouts and rescue:** every River client sets `JobTimeout`
    explicitly to River's 1-minute default (the path rule takes
    milliseconds) and `RescueStuckJobsAfter` to 2 minutes, above `JobTimeout`
    and well below `RunDeadline`, so a job left `running` by a mid-job SIGKILL
    is rescued and retried after about 2.5 minutes (rescue horizon plus River's
    30-second rescuer interval) instead of River's one-hour default. A killed
    `check.run` takes longer, about 7.5 minutes, because it is rescued only
    after 7 minutes. Only
    serve participates in River leader election: `mc worker` sets
    `queue.Config.LeaderElectionDisabled` and owns no periodic jobs, so
    serve alone is leader and the periodic jobs (`runs.sweep` recovery sweep,
    `proposals.sweep` and the mirror watcher), scheduled retries, stuck-job
    rescue and cleanup run regardless of which role starts first. Serve does
    not poll the checks queue but registers a rescue-only `check.run` worker
    (`checkrun.RescueOnlyWorker`, timeout `checkrun.WorkerRescueAfter` 7
    minutes) so its leader rescuer knows the kind and ignores a running model
    check until past 7 minutes instead of discarding it as an unknown kind;
    the rescue-only worker refuses to run a check job. Retries
    use `ExponentialRetryPolicy` (1s base delay doubling per attempt, capped
    at 5 minutes) instead of a fixed 2s delay; each delay is measured from
    the failed attempt's completion (`time.Now`), so a slow attempt still
    schedules a future retry and River never falls back to its own
    `attempt^4` default after the 5-minute cap, and the job is discarded once
    `MaxAttempts` is reached. The schedule is deterministic with no jitter
    (acceptable with four workers; jobs failing together retry together).
    These bounds are
    test-tunable in `queue.Config` (`RescueAfter`, `RetryDelay` and
    `MaxRetryDelay` beside `FetchPollInterval` and `JobTimeout`); roles never
    read them from env. The
    queue defaults stay the fast flow steps' bound; `checkrun.Worker.Timeout`
    bounds a model-check job to `checkrun.MaxModelJobTimeout` (6 minutes) and
    `mc worker` sets its checks-queue client `JobTimeout` to 6 minutes with
    `RescueAfter` 7 minutes, above the per-worker timeout and below the
    10-minute run deadline, while the serve leader rescuer uses the same
    7-minute `checkrun.WorkerRescueAfter` threshold via the rescue-only
    worker; tests prove a slow model call is cancelled by its model timeout
    and not rescued while legitimately running, and that serve ignores a
    running check for 3 minutes and rescues one stuck past 7.
  - **Grants and graphs:** `mc_signer` and `PUBLIC` get nothing on the River
    tables; `mc_app` gets the full DML River needs; `mc_worker` gets
    `SELECT, INSERT, UPDATE` on `river_job` and `river_queue` plus `USAGE` on
    `river_job_id_seq`, the `river_job_state` type and
    `river_job_state_in_bitmask` only (no `river_leader`, delete, cleanup or
    leader election). The worker side
    (`internal/flow/checkrun` and its flow base) links no GitHub, signer,
    ingest or SOPS code; `mc worker` reads `MC_DATABASE_URL` plus the optional
    paired `MC_SECRETS_DIR`/`MC_AGE_IDENTITY_FILE` paths for worker SOPS keys.
  - **Gated repos and orgs:** the gated repo list is `policy.Repos` inside the
    policy document, covered by the policy hash, so it changes with keys in a
    new version and a new decision key. `mc serve` refreshes the receiver and
    reconciler from the latest policy (no new env setting); serve gets its
    webhook HMAC secret from `app.sops.yaml` (`github_webhook_secret`) and
    refuses to start without it.
- Settle recovery joins the indexed `decisions` table instead of scanning later events for each decision. The scan was quadratic and could use up the whole sweep budget.

### Packages

- `internal/{queue,flow,flow/checkrun,policystore}`: River wrapper, transactional flow steps, worker-side check runner, first policy seed

## Not built yet

- Follow-ups on recovery after a killed worker, including a rule check waiting as long as a model check (#221).
- A way to release a PR again when its recorded release expired or stopped counting before it settled (#192, #286).
- Rolling a policy back onto a decision that never finished records `run_lost` at once (#223).
- Sweep errors in the service log (#192).
