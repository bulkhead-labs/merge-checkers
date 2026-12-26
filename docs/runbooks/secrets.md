# Secrets keyslots runbook

Merge Checkers keeps each service's secrets in one standard SOPS YAML file
(`<service>.sops.yaml`) with flat string values and every leaf encrypted. The
file's data key is wrapped to one or more keyslots. `mc secrets edit | rotate |
add-keyslot` and `mc init github` manage the files; teams that use `sops` can
still read them directly.

## Keyslot kinds and representation

| Kind | Spec | Unlock | Recipient in the SOPS file |
| --- | --- | --- | --- |
| age key-file | `age:PATH` | age X25519 identity file (mode 0600) | `age1...` |
| SSH key-file | `ssh:PATH` | unencrypted SSH ed25519 or RSA private key file (mode 0600) | `ssh-ed25519 ...` / `ssh-rsa ...` |
| passphrase | `passphrase[:PATH]` | standard age scrypt-encrypted X25519 identity file (mode 0600); hidden passphrase prompt | the identity's `age1...` recipient |
| TPM | `tpm[:PATH]` | `age-plugin-tpm` identity file; touch/unlock through the terminal | `age1tpm1...` |
| YubiKey | `yubikey[:PATH]` | `age-plugin-yubikey` identity file; touch through the terminal | `age1yubikey1...` |

- A passphrase keyslot file is a standard age scrypt-encrypted file holding one
  `AGE-SECRET-KEY-1...` line (armored by default). The identity is never written
  in the clear; only its public recipient goes into the SOPS file.
- A plugin keyslot file (`tpm`/`yubikey`) is a private regular mode-0600 file
  with two lines (comments and blank lines allowed):

  ```
  # identity (needed to unlock)
  AGE-PLUGIN-YUBIKEY-1...
  # public recipient for the same key (needed to seal)
  age1yubikey1...
  ```

  Generate these with `age-plugin-yubikey --generate` / `age-plugin-tpm` and
  copy the public recipient printed/derived by the plugin as the second line.
- Default paths when `PATH` is omitted: `passphrase` uses
  `<secrets-dir>/keys/<service>-passphrase.age`; `tpm` and `yubikey` use
  `<secrets-dir>/keys/<service>-tpm.identity` and
  `<secrets-dir>/keys/<service>-yubikey.identity`.
- **Plugin allowlist:** `mc` resolves plugin executables only from its pinned
  absolute allowlist (`/usr/bin/age-plugin-tpm`,
  `/usr/local/bin/age-plugin-tpm`, `/usr/bin/age-plugin-yubikey`,
  `/usr/local/bin/age-plugin-yubikey`). It never uses `PATH`, a shell or an
  environment override, and refuses an executable that is a symlink, not
  executable, group/world-writable, setuid/setgid, or not owned by root or the
  current user. The checked file is executed by descriptor through
  `/proc/self/fd/3` (fail closed if unavailable), so replacing the path after
  the check cannot change which executable runs. Plugin protocol lines and
  stanza bodies are capped and every read/write has a bounded deadline (two
  minutes by default so an interactive hardware touch or slow TPM can finish
  after a plugin prompt/confirm stanza; a hung or oversized plugin fails closed
  once the bound expires). The same deadline applies when sealing or rewriting
  plugin recipients; an internal caller can override it with
  `Options.PluginIOTimeout`.
- The loader accepts only age X25519, SSH and `tpm`/`yubikey` plugin
  recipients, one standard `sops.age` key-group, flat encrypted leaves and
  strict metadata; it checks the MAC in constant time, ignores SOPS age
  environment variables and default paths, and takes identities only from
  explicit files or the terminal/plugin.
- Init requires at least two distinct keyslots, at most one TPM and at least
  one recovery keyslot (age, SSH, passphrase or YubiKey). Defaults always pick
  a TPM or passphrase boot keyslot; explicit sets accept any supported kinds as
  long as this rule holds (for example legacy age key-file + SSH recovery).
  `mc dev` keeps its single age key-file keyslot.

## `mc init github` keyslot selection

Existing `--signer-age-identity-file FILE` and `--app-age-identity-file FILE`
remain the age key-file keyslot shorthand. Keyslot specs are repeatable:
`--signer-keyslot KIND[:PATH]` and `--app-keyslot KIND[:PATH]`.

- With no keyslot flags/age shorthand for a service, init picks defaults by
  probing `/dev/tpmrm0`:
  - `/dev/tpmrm0` present: TPM boot (`tpm`) and YubiKey recovery (`yubikey`).
  - no `/dev/tpmrm0`: sealed boot with a passphrase boot keyslot
    (`passphrase`, writing an age scrypt-encrypted identity file under
    `secrets/keys/`) and YubiKey recovery (`yubikey`). To use SSH or another
    passphrase as recovery, pass it explicitly with `--*-keyslot`.
- Explicit specs (or a legacy age flag) are combined. Before the GitHub
  manifest flow starts, init refuses fewer than two keyslots, duplicate spec
  strings, more than one TPM, no recovery keyslot, missing or bad age/SSH
  keyslot files, bad existing passphrase identity file metadata, missing
  plugin keyslot files or unavailable plugin executables, and duplicate known
  recipients (for example the same age/SSH/plugin key through another path). A
  missing passphrase identity file is allowed here because init creates it
  later, and init never prompts for a passphrase before the manifest flow.
- Passphrase prompts (including decrypting an existing passphrase identity),
  passphrase identity creation and the final duplicate-recipient/two-keyslot
  check run after the manifest conversion and before any secret file is
  sealed.
- Init never writes a plaintext unlock key to disk. On a failed seal it removes
  any passphrase identity files it created (checking the file identity, so a
  concurrently replaced path is left alone); on success the encrypted identity
  file stays for unlock.
- Passphrase, TPM and YubiKey input is read from the controlling terminal
  (`/dev/tty`, no echo for secrets) or through the plugin's touch/confirm
  prompt; it is never accepted from argv, environment variables or stdin.

## Managing keyslots

```sh
# Add a recovery SSH key (existing keyslots and values are preserved).
mc secrets add-keyslot --service signer --secrets-dir secrets \
  --unlock age:keys/signer.agekey --add ssh:keys/signer-recovery

# Add a YubiKey and a passphrase keyslot.
mc secrets add-keyslot --service app --secrets-dir secrets \
  --unlock passphrase:secrets/keys/app-passphrase.age \
  --add yubikey:secrets/keys/app-yubikey.identity \
  --add passphrase:secrets/keys/app-recovery-passphrase.age

# Edit values with hidden prompts (existing key names are listed; enter an
# empty name to finish; no plaintext temporary file is written).
mc secrets edit --service signer --secrets-dir secrets \
  --unlock yubikey:secrets/keys/signer-yubikey.identity

# Rotate the data key and all value ciphertexts; requires two keyslots.
mc secrets rotate --service worker --secrets-dir secrets \
  --unlock tpm:secrets/keys/worker-tpm.identity
```

- `--secrets-dir` must be an existing directory owned by the current user with
  mode 0700 (symlinks are refused); `mc init github` creates a missing one with
  mode 0700 and applies the same check.
- Writes are atomic mode-0600 renames; symlinks, non-regular files and wrong
  service names are refused.
- A wrong keyslot/passphrase or denied touch fails closed before any write or
  prompt loop. `edit` and `rotate` refuse files with fewer than two keyslots
  (use `add-keyslot` to add a second keyslot first).
- No command prints or logs key material or secret values.
- `add-keyslot` is additive: existing keyslots stay until removed with `sops
  updatekeys` (or a future explicit remove command); rotate the data key after
  changing keyslots and re-seal with the intended set.

## Worker model key host bindings

Every worker model key has a sealed `<key_name>_hosts` value beside it in
`secrets/worker.sops.yaml`. The worker releases a key only for a listed exact
`host` or `host:port`, whatever a policy's `base_url` says; an unlisted host or
a missing binding sends no request and holds the PR with
`model_host_not_allowed`. Enter both values with `mc secrets edit` (or seal
them with your own SOPS tooling):

```yaml
model_api_key:        <the key>
model_api_key_hosts:  api.deepseek.com, 127.0.0.1:8000
```

- Entries are comma-separated exact hosts. No port means 443. Loopback entries
  (`localhost`, `127.0.0.0/8`, `::1`) must name the port. Matching is ASCII
  case-insensitive on the canonical host and effective port parsed from the
  policy `base_url` (https default 443, http loopback default 80). Non-ASCII
  `base_url` hosts (literal or percent-encoded) are refused before matching;
  an ASCII punycode name only matches if it is the exact sealed host.
- Wildcards, schemes, paths, user info, trailing/leading dots, non-ASCII
  names, metadata hostnames, link-local/unspecified/multicast addresses,
  duplicate entries, empty entries and more than 16 entries are refused.
- A key name ending in `_hosts` is reserved and never resolves to a key.
- A malformed `_hosts` value makes `mc worker`, `mc eval` and
  `mc models probe` fail before any call (the error names the `<key>_hosts`
  secret name, never its content). A key without `_hosts` still lets the
  worker start and run rule checks, but logs a warning naming the key and its
  LLM checks fail closed.
- `mc dev`, `mc play` and `mc demo` seal the loopback fake model's `host:port`
  automatically. Real-model `mc eval` and `mc models probe` runs need a manual
  hosts entry in the local worker SOPS file for every endpoint host and port
  you use (for example `.mc/eval/secrets/worker.sops.yaml`), or they exit 2
  with `model_host_not_allowed`.
- Known limit: the binding is to a host, not a path. On a gateway serving many
  customers from one host another customer's path still matches; prefer a
  provider's own host.
- When rotating a model key, update its `_hosts` value in the same edit and
  rotate the file data key as usual.

## Recovery

1. Unlock with any remaining working keyslot (boot or recovery) or the
   passphrase identity file.
2. Add a fresh keyslot: `mc secrets add-keyslot ... --unlock ... --add ...`.
3. Rotate values: `mc secrets rotate ... --unlock ...` so a fresh data key is
   sealed to the new set.
4. If a lost/compromised keyslot must be removed from the SOPS metadata, remove
   it with `sops updatekeys` against the intended recipient set (or re-run init
   on fresh files), then rotate again.

## Real TPM and YubiKey manual checklist

The build VM has no `/dev/tpmrm0`, age plugins or YubiKey hardware, so the
automated suite uses a test-only fake plugin that speaks the real age plugin
protocol plus fail-closed cases. Before a release, run this checklist on real
hardware:

- [ ] Install `age-plugin-tpm` and `age-plugin-yubikey` at the pinned allowlist
      paths (regular executable files, not symlinks, not group/world-writable,
      not setuid/setgid, owned by root or the current user).
- [ ] Generate a TPM identity/recipient and a YubiKey identity/recipient; write
      mode-0600 keyslot files with both lines.
- [ ] On a host with `/dev/tpmrm0`, run `mc init github` with no keyslot flags
      and confirm the SOPS files contain one `age1tpm1...` and one
      `age1yubikey1...` recipient, and no plaintext key on disk/env/argv.
- [ ] On a host without `/dev/tpmrm0`, run `mc init github` with no keyslot
      flags and confirm a passphrase prompt, a mode-0600 armored scrypt
      identity file, no `AGE-SECRET-KEY-` anywhere on disk, and one
      `age1yubikey1...` recipient plus the passphrase recipient.
- [ ] Unlock with TPM (unattended), passphrase (hidden terminal prompt) and
      YubiKey (touch prompt; allow up to the two-minute plugin protocol
      deadline for the touch); confirm the value decrypts and wrong
      passphrase/touch denial/cancel/missing device fails closed without
      writing.
- [ ] Run `mc secrets add-keyslot`, `edit` and `rotate` with TPM and YubiKey
      unlocks; confirm atomic mode-0600 output, two-keyslot enforcement, that a
      hardware touch wait longer than 10 seconds completes, and no key material
      in output, logs, argv or environment.
- [ ] Confirm a copied SOPS file cannot be unlocked by TPM on another machine
      and that a removed/absent YubiKey fails closed.
