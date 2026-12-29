# Secrets and boot

## Goal

No service secret should ever sit in plaintext on disk or in an environment variable. Each service's secrets are an encrypted SOPS file, decrypted in memory at start. The goal is that the machine's TPM unlocks them by default, with a YubiKey for recovery; services can't start from a TPM yet (see Not built yet).

## How it works today

- **Services start only from an age key file.** `mc serve`, `mc worker`,
  `mc signer` and `mc mirror` open their secrets file with the key in
  `MC_AGE_IDENTITY_FILE`: an age X25519 identity in a regular file, mode 0600.
  That file is plaintext, so whoever can read it and the secrets file can open
  the secrets. `mc audit verify --mirror`, `mc doctor --host`, `mc eval` and
  `mc models probe` read theirs the same way. A TPM, YubiKey, passphrase or SSH
  identity is refused there, and the service doesn't start. Those keyslots work
  today only to seal files in `mc init github` and to unlock them in
  `mc secrets`.
- **So init's default keyslots don't boot yet.** `mc init github` without
  keyslot flags seals to TPM or passphrase plus YubiKey, and the services can't
  open the result. For a gate that runs today, give each service an age
  key-file keyslot next to its recovery keyslot, with
  `--signer-age-identity-file` and `--app-age-identity-file` plus
  `--signer-keyslot` and `--app-keyslot`, or later with
  `mc secrets add-keyslot`.
- **One file per service:** `secrets/signer.sops.yaml`,
  `secrets/worker.sops.yaml`, `secrets/app.sops.yaml`, plus
  `mirror.sops.yaml` and `mirror-read.sops.yaml` for the optional mirror. Each
  role opens only its own file by name; keeping the other files away from it is
  up to the operator, since no compose stack exists yet. `mc init github`
  creates the signer and app files. No `mc` command creates the worker or
  mirror files: `mc secrets` only changes a file that exists, so those are made
  with `sops`. In dev, `mc dev` generates a fresh `keys/app.agekey` and
  `secrets/app.sops.yaml` (`github_webhook_secret`, `github_oauth_client_id`,
  `github_oauth_client_secret`) on every start for serve, never the signer's key, and points ghfake's App hook at serve through the
  fake-only control route `PATCH /_ghfake/v1/apps/{id}/hook-config` after
  serve is ready; the secret stays out of env, argv, `stack.json` and logs.
  `mc dev` also provisions a fresh worker identity `keys/worker.agekey` (0600)
  and `secrets/worker.sops.yaml` with a fresh random `model_api_key` sealed
  through the same age key-file path, passing only `MC_SECRETS_DIR` and
  `MC_AGE_IDENTITY_FILE` to the worker role (paths only, never values). `mc` embeds SOPS and age; `mc secrets edit | rotate |
  add-keyslot` manages them, and teams that use sops can use it directly.
- **Keyslots, like LUKS.** Each file's data key is wrapped to one or more
  unlock methods; `mc init github` requires two, one meant for boot and one for
  recovery.
- **`.env` holds deployment settings, never secrets.** Init writes none there.
- **No plaintext mode.** Tests and `mc dev` use an age key-file keyslot, which
  is still the encrypted path; `mc init github` never writes a plaintext unlock
  key to disk. `mc dev` provisions the dev signer key through the same age key-file
  path (`keys/signer.agekey` mode 0600, the App key sealed in
  `secrets/signer.sops.yaml`), and gives those paths only to the signer role.
- **The age key-file read path is built** (`internal/secrets`,
  `internal/secrets/sopsage`, `internal/secrets/appkey`). Each service has one
  standard SOPS YAML file (`<service>.sops.yaml`) with flat string values,
  age keyslot recipients and every leaf encrypted. The loader takes parsed
  identities from explicit regular 0600 identity files or terminal/plugin
  inputs supplied by the caller, ignores `SOPS_AGE_KEY` and every other SOPS
  age environment variable or default path, refuses unknown or non-age keys,
  checks the metadata and every encrypted leaf before decrypting, and compares
  the MAC in constant time. `sopsage` is the only importer of `getsops/sops`;
  only `cmd/mc` links it, through an in-process age-only key service.
- **Keyslots and `mc secrets`:** a SOPS `sops.age` key-group
  holds one entry per keyslot (age X25519 `age1...`, SSH `ssh-ed25519`/
  `ssh-rsa`, or plugin `age1tpm1...`/`age1yubikey1...`). A passphrase keyslot
  is a standard age scrypt-encrypted X25519 identity file
  (`AGE-SECRET-KEY-1...` armored, mode 0600) whose public recipient is one
  entry in the SOPS file; a plugin keyslot file holds the
  `AGE-PLUGIN-<KIND>-1...` identity and the public plugin recipient. Plugin
  executables resolve only from the pinned absolute allowlist passed by
  `cmd/mc` (`/usr/bin|/usr/local/bin/age-plugin-{tpm,yubikey}`, regular
  non-symlink executable, not group/world-writable or setuid/setgid, owned by
  root or the current user; executed by fd through `/proc/self/fd/3` so a
  path replacement after the check cannot swap it), never a shell, `PATH` or
  environment override; the in-process plugin client speaks the age plugin
  `recipient-v1`/`identity-v1` protocol with an empty environment, caps
  protocol lines and stanza bodies, bounds each read/write with a deadline
  (120s default so an interactive hardware touch or slow TPM can finish after
  a plugin prompt/confirm stanza; a hung plugin fails closed once the bound
  expires, and `Options.PluginIOTimeout` propagates through `Sealer` into
  existing-file decryption and recipient wrapping as well as
  `RewriteKeyslotSet`/`Edit`) and routes prompts/confirmations to the
  controlling terminal, failing closed on missing plugin/device, touch denial,
  crash, hang, oversized or malformed output or wrong identity. Init requires
  at least two distinct keyslots, at most one TPM and at least one recovery
  keyslot; the defaults always choose TPM or passphrase as the boot keyslot
  (which services can't use yet), while explicit
  sets accept any supported kinds that satisfy the rule (for example age
  key-file + SSH recovery): with `/dev/tpmrm0` it defaults to TPM + YubiKey recovery;
  without it, to passphrase (init creates the encrypted
  scrypt identity file under `secrets/keys/`, never a plaintext unlock key) +
  YubiKey default recovery or explicit SSH/passphrase recovery. `mc init
  github` accepts repeatable `--signer-keyslot KIND[:PATH]`/`--app-keyslot
  KIND[:PATH]`; `--signer-age-identity-file`/`--app-age-identity-file` stay
  the age key-file shorthand and count as one keyslot. Before the manifest
  flow it pre-validates keyslot spec counts/duplicates, age/SSH keyslot files,
  existing passphrase identity file metadata, plugin keyslot files/executable
  availability and known duplicate recipients; passphrase prompts/identity
  creation and the final duplicate-recipient/two-keyslot check run after the
  manifest conversion before sealing, and failed-seal cleanup removes only the
  passphrase identity file identity init created. `mc secrets add-keyslot
  --service SVC --secrets-dir DIR --unlock KIND[:PATH] --add KIND[:PATH]...`,
  `mc secrets edit ... --unlock ...` (hidden no-echo terminal prompts, no
  plaintext temporary file) and `mc secrets rotate ... --unlock ...` (fresh
  data key/leaf ciphertexts, enforces the two-keyslot rule) write atomically
  mode 0600, refuse symlinks/wrong service files and wrong unlock without a
  write, clear buffers best-effort and never print/log key material;
  `--secrets-dir` must be an existing mode-0700 directory owned by the
  current user, and `edit`/`rotate` refuse legacy single-keyslot files until
  `add-keyslot` adds a second keyslot. `mc dev`
  keeps its single age key-file keyslot. Real TPM/YubiKey hardware checks are
  a manual release checklist in [`docs/runbooks/secrets.md`](../runbooks/secrets.md);
  the automated suite uses a test-only fake plugin speaking the real protocol
  (re-exec test binary, never linked into `cmd/mc`) plus fail-closed cases.
  Serve loads the webhook secret and the App's OAuth client id/secret from
  `app.sops.yaml` at boot and validates `MC_GITHUB_WEB_URL`; a missing or
  empty webhook secret, OAuth client id or OAuth client secret stops the start. `appkey.JWTSigner` is the sign-this-JWT seam, so a key held elsewhere can
  replace the in-memory one later, and the signer file holds only the App private key. The signer boot
  path is `secrets.LoadIdentityFile` → `sopsage.Load` →
  `appkey.FromPEM`, then clears the PEM copy and destroys the bundle so only
  the signer seam stays in memory; missing `MC_SECRETS_DIR`,
  `MC_AGE_IDENTITY_FILE`, `MC_GITHUB_APP_ID` or any other required setting
  fails start (there is no default key path or GitHub URL). `mc worker` sets
  `MC_SECRETS_DIR` and `MC_AGE_IDENTITY_FILE` together (one alone fails start;
  neither keeps rule-only policies running with a fail-closed key source that
  returns `model_key_unavailable` for every LLM check), loads
  `secrets/worker.sops.yaml` through `LoadIdentityFile` + `sopsage.Load` into
  an in-memory bundle destroyed on shutdown, and copies only the named key
  into a redacted `models.Secret` cleared after each call; model keys never
  appear in policy, events, blobs, `run.recorded`, errors, logs or API
  responses, and are never read from env/argv/stdin/plaintext. In dev and tests
  every role runs as one OS user, so mode 0600 keeps key files from other
  users, not from other roles; tests run the leak scanner over the real
  role processes and state directory. ghfake's `state.json` holds only public
  App keys and token hashes; its public-key PEM header is the one non-secret
  header the dev stack allows.
- **What it doesn't stop:** root on a running host, where secrets sit in
  memory. [`product.md`](../product.md) says so under "The threat".

| Keyslot | Seals and unlocks in `mc init github` and `mc secrets` | Starts a service |
| --- | --- | --- |
| age X25519 key file | yes | yes, unattended |
| SSH key (age reads ed25519 and RSA keys natively) | yes | no |
| Passphrase (age scrypt) | yes | no |
| YubiKey (age-plugin-yubikey, installed by the operator at the pinned allowlist path) | yes, needs a touch | no |
| TPM 2.0 (age-plugin-tpm, installed the same way): the key is sealed to this machine, so a copied disk or backup can't open it | yes | no |

Real TPM and YubiKey hardware is checked by hand with the release checklist in [`docs/runbooks/secrets.md`](../runbooks/secrets.md).

### Packages

- `internal/secrets/`: keys and secrets core: service names, redacted value bundles, leak scanner, keyslot spec kinds (`age`, `ssh`, `passphrase`, `tpm`, `yubikey`) and age X25519 identity files; sopsage/ is the only SOPS importer (linked only by cmd/mc): strict multi-keyslot load/seal/keyservice for age X25519, SSH, passphrase (scrypt X25519 identity file), TPM and YubiKey with pinned plugin allowlist/executable checks (owner root/euid, setuid/setgid refusal, exec-by-fd, bounded protocol I/O/deadlines), in-process protocol client and plugin identity/recipient files; sopsagetest/ test helpers incl. the real-protocol fake plugin (test-only, never linked by cmd/mc); appkey/ the JWTSigner seam

## Not built yet

- Services unlocking their secrets from a TPM at start (#288). Until then they need a plaintext age key file on disk.
- Sealed boot and `mc unseal`, which is how a passphrase, YubiKey or SSH keyslot would open a service (#150). Until then a service that can't unlock its file does not start.
- A command that creates the worker's secrets file; `mc secrets` only changes existing files.
- Separate mounts, so each service sees only its own file (#152).
- Runtime secrets in the UI (#214).
- More unlock methods, in the table below.

| Planned unlock method | Would boot unattended | Planned for |
| --- | --- | --- |
| TPM 2.0 at service start, the default where `/dev/tpmrm0` exists. Proxmox, AWS (NitroTPM), GCP (Shielded VM) and Azure (Trusted Launch) offer virtual TPMs | yes | v0.2 |
| Passphrase, YubiKey or SSH key through sealed boot | no | v0.2 or later |
| Cloud KMS: AWS, GCP, Azure (SOPS native) | yes | v0.3 |
| OpenBao or Vault transit (SOPS native) | yes | v0.3 |
| The App key held in KMS; GitHub JWTs signed there, so the key never leaves | yes | v0.5 |
| Unseal from the browser with the team's WebAuthn keys (PRF extension), with an admin quorum | no | v0.5 |

The two designs:

- **Two boot modes.** Unattended: the TPM unlocks at start. Sealed: the gate
  starts closed, posts no passes and holds every PR until someone runs
  `mc unseal`. Sealed fails closed.
- **Runtime secrets are write-only.** Model keys and alert URLs entered in the
  UI will be stored in Postgres, encrypted to the age public key of the one
  service that uses them. The app will be able to write a model key; only the
  worker will be able to read it.
