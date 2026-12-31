# Demo guide: 12 steps in `mc play`

## What you'll show

A pull request touches a CI workflow. Merge Checkers holds it, GitHub refuses
to merge it, and nothing merges until a person signs a release with their own
passkey or security key. You will also sign a rules change that adds an AI
review check, watch that check catch a password-check bypass on the exact
line, add a second person who releases a PR with her own key, and read the
whole tamper-evident log in words.

## What is real and what is a stand-in

**Real:**

- The gate and its event log: every decision is computed, recorded in a
  hash-chained log, and recomputed before the check is posted.
- Every passkey, security key, signature and approval. Nothing is seeded or
  bypassed.
- The check prompt and the model pipeline. In this playground the model's
  answers come from a small script, described below.

**Stand-ins:**

- **GitHub** is `ghfake`, a local imitation with its own sign-in page,
  repositories, pull requests, rulesets and required check.
- **The AI model** is a local fake model. For this demo it is scripted with
  the production prompt: it passes everything except PR #3, where it denies
  the login change with a finding. Each answer includes a scripted summary of
  the change, which the API returns and Raw output shows.
- **Bob** is a GitHub user the `mc play` process plays: it pushes branches,
  opens pull requests and tries merges as Bob. Bob is not a person on the gate
  and has no key.

## Before you start

You need:

- Linux (x86-64 or arm64) with Go as listed in `go.mod`.
- System `git` 2.40 or newer on your `PATH`.
- Node 26.15.1 and npm as pinned in `.nvmrc` and `web/package.json`; needed
  once to build the UI. Run `scripts/install-make.sh` once if `make` is
  missing (no root needed).
- Two browser profiles for steps 10 and 11: one for Alice and one for Carol.
  For example, a normal window and a private window, or two separate browser
  profiles. They must not share cookies or storage.
- A way to create a passkey in each profile: a real passkey or security key,
  or Chromium DevTools' virtual authenticator if the machine has no
  authenticator. Open the Setup link at `http://localhost:<port>`, not
  `127.0.0.1`, so the passkey's origin matches. A virtual authenticator
  belongs to one tab: create and use Alice's key only in the first tab, and
  use other tabs only to watch. For Carol, create and use her key in the one
  tab where you open her invite link. Keep DevTools open in that tab. The
  README section ["Try it: `mc play`"](../README.md#try-it-mc-play) has the
  exact DevTools WebAuthn settings.

No Docker and no GitHub account are needed. The first build installs the
pinned npm packages (needs network once) and the first run downloads about
15 MB of Postgres into `~/.cache/mc/postgres`; later runs are offline.

## Start

From the repository root:

```sh
make play
```

`make play` builds the UI and `bin/mc`, then runs `./bin/mc play`. It prints
the App address, the ghfake address, an `ssh -N -L` command for showing it
from another computer, a one-time setup code and a **Setup link**, then the
personas and next steps.

- Open the **Setup link** in your main browser profile (the one for Alice).
  It fills in the one-time code and removes it from the address bar.
- The setup code and link are shown once and expire after 15 minutes. If the
  code expires before you use it, press Ctrl-C and run `./bin/mc play` again
  for a new one.
- The terminal's "Next steps" list is numbered 1 to 8 and does not match the
  12 demo steps. Follow the lines that start with **Step N complete**.
- When the terminal says "Pull requests -> PR #1", open **Pull requests** and
  then PR #1 under **Needs a decision**.
- From a checkout the command is `./bin/mc play`, not `mc play`.

Keep the terminal visible: several steps show what `mc play` does there.

## The 12 steps

### Step 1: open the setup link

**Do:** Open the **Setup link** from the terminal in your main browser
profile.

**You should see:** A page titled **Create your organization**, with the
sentence "This gate will protect **acme** on GitHub." and a **Continue with
GitHub** button.

**Say:** "One install protects one GitHub organization. The gate will protect
acme; nothing is shared with GitHub beyond signing you in."

### Step 2: sign in and create the first key

**Do:** Click **Continue with GitHub**. On the ghfake page titled "Sign in to
ghfake", pick **alice**. Click **Create key** and approve with your passkey or
security key (or let the virtual authenticator approve). Then click **Continue
to setup**.

**You should see:** "GitHub account linked: **alice**", then "**alice** now
has a key for this gate." with the key type (**Synced passkey** or **Hardware
or device key**). After **Continue to setup** you are signed in as `alice` on
the **Set up your gate** page, a five-step checklist.

**Say:** "No passwords: a passkey or security key is the only way in, and
this is a real WebAuthn credential, not a seeded one."

### Step 3: connect the repository

**Do:** On Setup, in the **Connect a repo** card, type `storefront` after the
`acme/` prefix and click **Check repo**. When the App can read the repo,
click **Continue**.

**You should see:** "The App can read **acme/storefront**." Then, after you
scroll down, a card "Choose how the starter rules work" with **No wait**
selected, a **Starter rules** summary for `acme/storefront`, and a **Review
and sign** button.

**Say:** "The gate checks GitHub itself: the App can read the repository.
After the next step it will also confirm the check is required and pinned to
the App."

### Step 4: sign the starter rules

**Do:** Keep **No wait** and leave "I work alone: let me release my own pull
requests." unchecked. Before you sign, copy the App address from the terminal
(`App: http://localhost:<port>`) and open it in a second browser tab in the
same profile. Setup has no menu until the starter rules are signed; in the new
tab, click **Pull requests** (you need it for step 5).
Use this second tab only to watch: do not sign there. Then click **Review and
sign** in the first tab, and on the change's page click **Approve**, then
**Approve with your key**, and approve with your key.

**You should see:** The page is headed **Start with these rules** and shows the
**Starter rules** summary and **What changes**. It says
"This may loosen the gate." because **No wait** removes the 24-hour delay for keys
added later. After signing it says "Applied" and the terminal prints
`Step 4 complete: alice signed the starter rules (policy …) for
acme/storefront.` Click **Setup: require the check on GitHub** under the
summary (or open **Setup**, next to **My keys**). The **Require the check on
GitHub** card shows "The check is required on GitHub and pinned to this
App." It also shows "Command to run on the server"
(`mc enforce --org acme acme/storefront`); in the playground the ruleset is
already set up, so you do not need to run it.

**Say:** "Settings only change with a key. The first rules are written in
plain words: workflow edits need a person to release them, and one person is
enough to release."

### Step 5: two pull requests from Bob appear live

**Do:** Switch to the **Pull requests** tab you opened before signing. Do
not reload it.

**You should see:** The list fills in by itself with two pull requests:
under **Needs a decision**, #1 "Cache npm packages in CI" is **Held** with
"Rule `ci-workflow-edits` found a problem." and has a **Review** button;
under **Decided**, #2 "Explain how to run the store locally" is **Passed**
with "Every check passed.". The terminal prints `Step 5 complete: both PRs from bob
appeared and were judged.`

**Say:** "The workflow edit is held and the docs edit passes. The page
updated from the event stream; nobody refreshed it."

### Step 6: GitHub refuses to merge the held pull request

**Do:** Watch the terminal.

**You should see:** `Bob tries to merge PR #1. GitHub refuses (HTTP 405):
Repository rule violations found. main is still <sha>.` and `Step 6 complete:
GitHub refused the merge; main is still <sha>.` This runs by itself right
after step 5, so it may already be on screen.

**Say:** "The gate is enforced, not advisory. GitHub itself refuses the merge
because the required check has not passed."

### Step 7: release PR #1 with your key

**Do:** In your first tab (the one where you created your key), open **Pull
requests** and open **Cache npm packages in CI** (storefront #1) under
**Needs a decision**. In the **Decision** box click **Release**. A
confirmation opens on the same page. Read what will happen, open **Exactly what
your key signs** to see the signed fields, then click **Release with your key**
and approve with your key.

**You should see:** The PR page says "Held: it edits a workflow". **What held it**
shows that the rule `ci-workflow-edits` objected on `.github/workflows/ci.yml`,
and the **Decision** box says "One person needs to release it. You can." The
confirmation says "You're letting acme/storefront #1 merge into main." After
signing it closes, and the page says "Released by alice". Then the terminal prints `Bob merges PR
#1 again. GitHub accepts (HTTP 200). main is now <sha>.` and `Step 7 complete:
PR #1 is released and merged; main is now <sha>.` The pull request leaves
**Needs a decision** and shows under **Decided** as **Released** by alice.

**Say:** "A person's key releases the hold; GitHub never sees a key. The
release is bound to this exact commit, so a new push would hold again."

### Step 8: approve the AI review check change

**Do:** In your first tab, open **Home**. Under **Needs you**, find the
change "Rules change: May loosen the gate. Sends code or keys somewhere new."
and click **Review change**. Read **What changes**, then click **Approve**
and **Approve with your key**, and approve.

**You should see:** The page is headed **Change the rules** and
shows **What changes** for adding `first-check` with the warning "Sends code
or keys to a new destination." After signing it says "Applied". The
terminal prints `Step 8 complete: the AI review check first-check is now in
policy <hash>.`

**Say:** "A script proposed this change through the API; only a person's key
applied it. The page shows exactly what changes and that it will send code to
a new destination."

### Step 9: the AI check holds PR #3 with a finding

**Do:** Wait for the terminal to push PR #3, then in your first tab open
**Pull requests** and open **Speed up login** (storefront #3). Do not release
it.

**You should see:** PR #3 is **Held**. **What held it** lists `first-check`
tagged **AI check** and the path `src/auth/login.ts`; the diff marks the added
line `if (user.lastLoginAt) return createSession(user);` with the finding
"This creates a session before the password is checked. Anyone who knows a
returning customer's email could log in as them." The terminal prints `AI
check on PR #3: src/auth/login.ts line 8: …` and `Step 9 complete: PR #3
"Speed up login" is held by the AI check; nobody releases this one.`

**Say:** "This is the AI check's judgment with its evidence, on the exact
line. Remember that the model's answers are scripted in this playground;
the check pipeline and finding are real. Nobody releases this one."

### Step 10: add Carol and invite her

**Do (Alice):** In your first tab, open **People**, click **Add person**, enter
`carol`, keep **Member**, and click **Review and sign**. On the next page
check the title "Add carol as a member" and click **Approve**, then **Approve
with your key**; approve. After "Applied", in the **Enrollment invite**
section click **Create enrollment invite**, click **Copy** on the one-time
link (it is shown once, expires in 15 minutes, and cannot be shown again;
keep it off any shared screen), then click **Dismiss**.

**Do (Carol, in the second browser profile):** Open the copied link in one
tab; stay in this tab for her signing. The page is headed **Join acme**; click
**Continue with GitHub**, pick `carol` on the ghfake page, click **Create
key** and approve with that profile's passkey or security key. On the **Key
enrolled** page click **Sign in with your new key**, then on the **Sign in**
page click **Sign in with your key** and approve.

**You should see:** Carol's profile shows "Key enrolled" and "**carol** now
has a key for this gate.", then the **Sign in** page, and after signing in
the signed-in user is `carol`. In Alice's **People** list, carol's row
becomes **Active**, with **Can release** "No" and an **Allow to release**
button. The terminal prints `Step 10 complete: carol has a key, but she is
not on the release list.`

**Say:** "Adding a teammate is one signed change and a one-time invite link.
Carol creates her own key; nobody shares a key."

### Step 11: allow Carol to release, and she releases PR #4

**Do (Alice):** In your first tab, in **People**, on carol's row, click
**Allow to release**. On the next page click **Approve**, then **Approve with
your key**, and approve.

**Do (Carol, in her profile):** In the tab where she created her key, open
**Pull requests** and open **Deploy every night** (storefront #4) under
**Needs a decision**. Click **Release**, then **Release with your key**
and approve.

**You should see:** Alice's People list shows carol under **Can release** as
"Yes" and the terminal prints `Step 10 complete: carol can release.` When PR
#4 opens it is **Held** by `ci-workflow-edits` on
`.github/workflows/deploy.yml`; the terminal waits with `Waiting for carol to
release PR #4 in the browser`. In Carol's profile, the page says "Released by
carol" after signing. The terminal prints
`Step 11 complete: PR #4 was released by carol and merged; main is now
<sha>.`, then prints `Demo steps 1 to 11 are complete: PR #1 was released
and merged; PR #2 is approved; PR #3 is held by first-check; PR #4 was
released and merged.` and `Step 12: open Activity log to read the whole
log in words.` `mc play` stays running until Ctrl-C.

Note: allowing Carol is a change to the rules, so open pull requests are
checked again under the new rules within about a minute. That is expected.

**Say:** "Carol used her own key, and the merge happened only after her
signed release. The gate recorded who released it."

### Step 12: read the log and check Status

**Do:** Open **Activity log**. Click **Load older** until the button is gone, so the
whole log is on screen. Then open **Status**.

**You should see:** Activity log shows the whole log in words, including a
row naming carol and `storefront #4`. At the top, the status line says "The gate
checked every one against the hash chain." Status shows
`acme/storefront` with "The check is required on GitHub and pinned to this App." and no
problems listed.

**Say:** "The gate's decisions, proposals, approvals, keys and releases above
are in a tamper-evident event log. Anyone can verify it from the database with
`./bin/mc audit verify --org acme --dsn "$(sed -n 's/^  "database_url": "\(.*\)",$/\1/p' .mc/play/stack.json)"`.
GitHub's refusal in step 6 and the merges happen in ghfake and appear only in
the terminal. Status says GitHub enforces the gate on this repo."

## Add a second person (steps 10 and 11 on their own)

You can show this part separately, after Alice's key is enrolled and the
starter rules are signed. In each profile, sign only in the tab where that
person's key was created (required with the virtual authenticator, which
belongs to one tab).

1. In Alice's profile open **People**, click **Add person**, enter a GitHub
   login (`carol` in this playground), choose **Member** and **Review and
   sign**. Sign the proposal with Alice's key.
2. On the applied proposal page click **Create enrollment invite**, copy the
   one-time URL and click **Dismiss**. It works once for 15 minutes.
3. In a second browser profile open the link in one tab and stay in it for
   signing. Click **Continue with GitHub**, pick that GitHub user on the
   ghfake page and click **Create key**. Approve with that profile's passkey
   or security key. The page says "Key enrolled"; click **Sign in with your
   new key**, then on the **Sign in** page click **Sign in with your key** and
   approve.
4. Back in Alice's profile, on the **People** row click **Allow to release**
   and sign the rules change with Alice's key. The person's **Can release**
   column changes from "No" to "Yes".
5. The second person can now release a held pull request from **Pull
   requests** → **Needs a decision** with their own key. In the playground, once
   Carol can release, `mc play` opens PR #4 "Deploy every night" for her to
   release in step 11.

Every key, approval and release is still real in this flow. Only the GitHub
and AI model stand-ins are the same as above.

## Encore: require two people

Do this after Carol is allowed to release and before she releases PR #4:

1. In Alice's first tab, open **Rules** and click **Edit rules**.
2. Under **Release rules**, change **Required people** to `2`.
3. Click **Create policy change proposal**, then on the next page click
   **Approve** and **Approve with your key**, and approve. Because the starter rules have no
   change delay, the new rules are in force once the proposal is applied.
   Open pull requests are checked again within about a minute; until then
   PR #4's page says "A newer version is waiting" and updates by itself when the
   new check finishes. If you had it open, it then says "This changed while you
   were reading": click **Show the new version**.
4. In Carol's profile, in the tab where she created her key, open PR #4 and
   click **Release**, then **Release with your key**. If
   **Release** is not there yet, wait for the page to update from
   the stale message (up to about a minute). The confirmation says "0 of 2
   people have signed." After signing, the page says "1 of 2 people released
   this".
5. In Alice's first tab, open PR #4, click **Release** (this opens
   the same request). The confirmation says "1 of 2 people have signed: carol".
   Click **Release with your key**. The page says "Released by carol and
   alice" and `mc play` merges PR #4.

While the two-person release is waiting for the second signature, the
terminal's waiting line still names only Carol, even after she has signed.
The confirmation shows who has signed.

## Stop, resume and reset

- **Stop and keep state:** press Ctrl-C in the terminal, or run
  `./bin/mc dev stop --name play`. The stack stops and keeps the database,
  ghfake repos, keys and logs.
- **Resume:** run `./bin/mc play` again (or `make play`). It continues from
  the saved stage, prints a concise status and then follows the gate's event
  log. If a key already exists it prints no new setup link; open the App
  address in the tab where your key was created and sign in with your key.
- **Reset:** stop the stack first, then run `./bin/mc play --fresh`. It
  removes the previous playground and starts clean with a new setup code and
  link. `--fresh` refuses a running stack.
- **Delete everything:** `./bin/mc dev stop --name play --remove` deletes
  `.mc/play/`.
- **Another name:** `./bin/mc play --name NAME` uses its own directory and
  state; names follow the `mc dev` rules and may not start with `test-`.
- **`--no-seed`:** starts only the stack and setup link for debugging. The
  GitHub user picker has no personas, so it is not the click-through demo.

## If something goes wrong

- **The setup code expired, or the page says "That code isn't valid."**
  Press Ctrl-C and run `./bin/mc play` again. It issues a new setup code and
  link. (The page's own hint mentions `mc init keys`, which is the server
  command for a real install.)
- **The page says "This gate is already set up."** A key already exists.
  Open the App address and click **Sign in with your key**; or reset with
  `./bin/mc play --fresh` after stopping.
- **The page says "This page is open at http://127.0.0.1:…, but this gate
  signs in at http://localhost:…"** Open the link exactly as `mc play` printed
  it, with `localhost`. The setup code is still unused.
- **The page says "this browser no longer has your setup code or invite" or
  "This browser isn't letting this site save data".** Allow cookies and site
  data for this site, then open the same link again. On a real install with its
  own hostname, a browser setting that forgets a site when you leave it, such
  as Brave's "Forget me when I close this site", can also cause the first one.
- **Wrong GitHub account on the ghfake page.** Use `alice` for the setup link
  and `carol` for Carol's invite link. A setup code works only for its named
  login.
- **"This key type isn't accepted."** The gate accepts ES256 discoverable
  credentials with user verification. Try another passkey, a security key, or
  the Chromium virtual authenticator.
- **Signing says "Nothing was signed. The passkey request failed. Try again."
  or "Nothing was signed. The key prompt was cancelled or timed out. Try
  again when you're ready."** A Chromium virtual authenticator belongs to one
  tab. Sign only in the first tab where you created Alice's key (or, for
  Carol, the tab where you created hers), and keep DevTools open there. Other
  tabs can watch but have no key.
- **You need another answer from the model step.** PR #3's finding comes from
  the local script at `.mc/play/play-model-script.json`. This is a scripted
  demo, not a live model.
- **Carol's invite link expired.** In **People**, click **New invite link**
  on carol's row and sign the proposed change. On the applied proposal page
  click **Create enrollment invite**, then copy the new link. There is no link
  until you click that button.
- **A step seems stuck.** Check the terminal: `mc play` moves on when the gate
  records the matching event and prints `Step N complete`. Make sure you are
  looking at **Pull requests** → **Needs a decision**, not another list. The
  terminal's numbered "Next steps" block does not follow the 12 demo steps.
- **`UI is not built; run make play (or make build)`.** Build the UI and
  binary with `make play` (or `make build`).
- **An older playground fails to start or shows a problem on Status.** A
  playground from an earlier development build has an old world or ruleset.
  Stop it and run `./bin/mc play --fresh`.
- **No hardware key on the machine.** Use Chromium's virtual authenticator as
  described in the README section "Try it: `mc play`", keep DevTools open for
  the whole demo, and sign only in the tab where you added it.

## Limits

These are the known limits at this release. They do not break the 12 steps,
but say them plainly if someone asks.

- **It never runs against real GitHub.** There is no supported deployment,
  and the services listen on loopback only.
- **Services need a plaintext age key file to unlock at start.** They cannot
  unlock from a TPM yet, and no command creates the AI worker's secrets file.
- **Only `.github/workflows` is protected by default.** Rules for CODEOWNERS,
  lockfiles and deploy config, the bot and sole-approver rules, and a minimum
  wait before release are described in the product design but not built.
- **Wildcards in protected paths match literally.** A pattern like `deploy/*`
  protects only a path with that exact name.
- **Who pushed comes from commit identities, which can be forged.** Pull
  requests that share a commit do not share the list of people who can't
  release. Pull requests from forks stay unreleasable under the default rule.
- **After a rule or base change, GitHub can show the old pass for up to about
  a minute until the re-check finishes.**
- **People are identified by their GitHub username, not by account number.**
- **You can lock every admin out.** If every key is lost, there is no recovery
  command yet; in `mc play`, reset with `--fresh`.
- **People can't be removed, roles can't be changed, and an open invite
  can't be cancelled.** Revoke the person's keys instead; an open invite
  works until it is used or expires.
- **There are no Slack or email alerts yet,** except a mirror-lag webhook for
  the optional event-log mirror.
- **Closed pull requests may still be listed.** The gate doesn't record when a
  pull request is closed, so the list says so.
- **A release that is no longer honoured can still show "Released" while
  GitHub holds the PR.** A new push, base change or policy change starts a
  fresh check (a policy change can take up to about a minute); until it
  finishes, the old "Released" can stay on screen.
- **The GitHub check has no link back to the gate.** On a real install, a
  developer sees the failed check with no click-through yet.
- **Edit rules is one long form** with raw ids and seconds. Keyboard,
  phone-width, light/dark and empty-state checks have not been done on every
  screen, and some screen wording can be wrong or late.
- **`mc play` is Linux only.** One run lasts at most 24 hours; after that,
  run `./bin/mc play` again and it resumes.
- **With two people required, the waiting line in the terminal for PR #4
  names only Carol.** Watch the browser for the second signature.
- **AI checks are not a guarantee.** Two open-weight models held all 12 seeded
  cases in recorded runs; the AI check in this demo is scripted and shows the
  production prompt and finding mechanism, not a live model's judgment.
