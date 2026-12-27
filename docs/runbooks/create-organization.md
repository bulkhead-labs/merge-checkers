# Runbook: create the organization in the browser

## What the admin does

1. On the server, run `mc init keys --org acme --github-login alice --rp-id HOST --origin URL`.
   It prints a one-time setup code and a `<origin>/create-organization#code=…` link.
   `mc dev` and `mc play` print the same on first start.
2. Open the gate. On an unclaimed gate it shows **Create organization**.
   Type the code, or open the link, which fills it in and removes the fragment
   from the address bar. Confirm "This gate will protect **acme** on GitHub".
   On a gate that already has a key it says "This gate is already set up."
   instead, and a used setup link does not suggest running `mc init keys`
   again.
3. Choose **Continue with GitHub** and sign in as the named GitHub account.
   A different account is refused without naming the expected login; the code
   stays usable.
4. Create the first key (a synced passkey or a hardware/device key), then
   choose **Continue to setup**. The first key works immediately.
5. On **Setup**, connect a repo, check that the App can read it, choose
   **No wait** or **24 hours** for later keys and whether you work alone, then
   review and sign the starter rules on the approval page.
6. Run the printed `mc enforce --org acme acme/storefront` on the server, give
   the printed `gh api` commands to a GitHub admin to run, then choose
   **Check again**. Step 5 is done only when doctor says the check is required
   and pinned to the gate's App.

The setup code is 20 characters in five groups, works once for 15 minutes,
only for the named GitHub account, and is stored only as a hash. Running
`mc init keys` again before the first key cancels the old code and issues a
new one. Once any key exists (even a revoked one) the command refuses.

## Public addresses need proxy rate limits

There is no rate limiter in v0.1. A gate exposed beyond loopback/tailnet needs
request limits at the reverse proxy, including `/v1/enroll/inspect`,
`/v1/enroll/github/*` and `/v1/setup`.

## Mistyped org on a gate that never had a key

`mc init keys` refuses a different org on a configured gate, including case or
whitespace variants, and the first run rejects surrounding spaces. If the gate
was set up with a mistyped org and no key has ever been enrolled, the org is
already in the append-only event log (`gate.rp_configured`), so it cannot be
edited in place. Start again on the empty gate:

1. Confirm no credential exists (`mc init keys` refuses once any key exists,
   even revoked, and this recovery is only for a gate that never had a key).
2. Stop `mc serve` and `mc dev` if running.
3. Recreate the empty database, run the migrations, and run `mc init keys`
   again with the right `--org`, `--github-login`, `--rp-id` and `--origin`.
   The old log and its event hashes are discarded with the database; keep the
   old data directory only if investigating, not for continuing.
4. Open the gate and follow the steps above. Any earlier setup link stops
   working once the database is recreated.
