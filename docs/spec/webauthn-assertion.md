# WebAuthn assertion verification

This is the contract for `internal/webauthn.VerifyAssertion`, the one
WebAuthn assertion verifier shared by the app and the signer. It is a pure
Go function: standard library only, no I/O, no clock and no globals. The
caller computes the action digest, the expectation and the clock-dependent
fields (nonce, expiry, `usable_after`), and owns recording the accepted
counter and any regression event.

The package does not import `internal/engine`, and it does not decode the
assertion JSON carried by `release.recorded`. That wire shape is defined in
[`decision-events.md`](decision-events.md) and decoded by
`internal/facts.DecodeReleaseAssertion`; this package still takes the decoded
bytes and does no JSON parsing or clock reads. Registration and attestation
parsing are out of scope here (#54); registration attestation verification is
covered by [`mds3-attestation.md`](mds3-attestation.md) (#61).

Two additive, strict helpers are exported for the sign-in flow (#55) and do
not change `VerifyAssertion` semantics: `ChallengeFromClientData` reuses the
same strict client-data parser to return the canonical challenge string and
its 32 bytes (no second JSON parser; the verifier still checks type, origin,
challenge and everything else itself), and `SignCountFromAuthenticatorData`
reads the big-endian signature counter from 37-byte authenticator data so the
caller can record a refused counter regression. Both fail closed with the
same `*webauthn.Error` reason codes.

## Inputs

```go
type Alg int64
const ES256 Alg = -7 // ECDSA with SHA-256 on P-256

type Credential struct {
    ID             []byte // credential id
    Alg            Alg    // COSE algorithm; only ES256 is accepted in v0.1
    PublicKey      []byte // SubjectPublicKeyInfo DER
    BackupEligible bool   // enrolled backup-eligible flag
    SignCount      uint32 // counter accepted before this assertion
}

type Expect struct {
    RPID      string   // relying party id (the gate's hostname)
    Origin    string   // exact expected origin, e.g. https://gate.example.com
    Challenge [32]byte // the action digest
}

type Assertion struct {
    CredentialID      []byte
    AuthenticatorData []byte
    ClientDataJSON    []byte
    Signature         []byte
    UserHandle        []byte
}

type Result struct {
    UserPresent    bool
    UserVerified   bool
    BackupEligible bool
    BackupState    bool
    SignCount      uint32
    UserHandle     []byte
}

func VerifyAssertion(cred Credential, exp Expect, a Assertion) (Result, error)
```

`Result` is returned only when every check passes. Every failure is a
`*webauthn.Error` with a `Reason` from the closed set below; `errors.Is`
matches the exported `Err*` sentinels. There is no panic path and no partial
success: a refusal never returns a counter for the caller to record.

## Checks, in order

1. **Inputs.**
   - `Expect.RPID` and `Expect.Origin` must be non-empty
     (`invalid_expectation`).
   - `Credential.ID` must be non-empty and equal `Assertion.CredentialID`
     (`credential_mismatch`).
   - `ClientDataJSON` must be non-empty and at most 8 KiB
     (`malformed_client_data`).

2. **Collected client data** is valid UTF-8 and a single JSON object.
   Duplicate top-level members are refused (`malformed_client_data`), so two
   parsers cannot disagree on a member value. Known members must have the
   right JSON type: `type`, `challenge`, `origin` and `topOrigin` are
   strings; `crossOrigin` is a boolean; `tokenBinding` is an object with a
   known string `status`. `type`, `challenge` and `origin` are required
   (`malformed_client_data`). Unknown
   top-level members are ignored, as WebAuthn requires. Then, in order:
   - `type == "webauthn.get"` (`wrong_type`);
   - `challenge` is canonical unpadded base64url of exactly 32 bytes,
     compared with `Expect.Challenge` in constant time; padding, the standard
     alphabet and non-canonical trailing bits are refused
     (`challenge_mismatch`);
   - `origin` equals `Expect.Origin` byte for byte, with no normalization,
     case folding, default-port or trailing-slash leniency (`wrong_origin`);
   - `crossOrigin` true or any `topOrigin` member present (`cross_origin`);
   - `tokenBinding.status == "present"` (`unsupported_client_data`); the
     legacy statuses `supported` and `not-supported` are accepted.

3. **Authenticator data.**
   - Shorter than 37 bytes, or longer than 37 bytes without the AT or ED
     flag, is `malformed_authenticator_data`.
   - The AT flag (attested credential data) and ED flag (extensions) are
     refused in an assertion (`unsupported_authenticator_data`); the verifier
     requests no extensions and parses no CBOR.
   - Exactly 37 bytes are required. `rpIdHash` equals `sha256(Expect.RPID)`
     in constant time (`rp_id_mismatch`); UP is set (`user_not_present`); UV
     is set (`user_not_verified`); BS without BE is
     `malformed_authenticator_data`. RFU bits are ignored, as the
     specification says.

4. **Algorithm and key.**
   - Only `Alg == ES256` is accepted (`unsupported_algorithm`).
   - `PublicKey` parses with `x509.ParsePKIXPublicKey` to an `*ecdsa.PublicKey`
     on P-256 (`malformed_public_key`).

5. **Signature.**
   - Empty or longer than 72 bytes (the DER ES256 maximum) is
     `malformed_signature`.
   - ECDSA P-256 with SHA-256 over
     `sha256(authenticatorData ‖ sha256(clientDataJSON))` must verify with
     strict ASN.1 DER (`bad_signature`, which also covers non-DER signatures,
     trailing bytes and the wrong key).

6. **Backup eligibility.** The assertion's BE flag must equal
   `Credential.BackupEligible` (`backup_eligible_mismatch`).

7. **Sign counter, checked last.** So `counter_regression` only ever
   describes an assertion that is otherwise cryptographically valid and safe
   for the caller to record:
   - stored `0` and new `0` means the authenticator keeps no counter and is
     accepted;
   - a new value strictly greater than the stored value is accepted and
     returned in `Result.SignCount`;
   - anything else (equal non-zero, a lower value, or a non-zero stored value
     followed by `0`) is `counter_regression`.

   The caller passes as `Credential.SignCount` the counter it accepted
   before this assertion. Recording a regression without auto-revoking, and
   reading/writing the counter, is the caller's job (#53/#55/#57). The signer's
   `WebAuthnVerifier` passes the counter from the assertion timeline before the
   matching `credential.asserted` entry and never writes nonce or credential
   rows.

## Reason codes

| Reason | Meaning |
| --- | --- |
| `invalid_expectation` | empty expected RP ID or origin |
| `credential_mismatch` | empty stored credential id, or id differs from the assertion |
| `malformed_client_data` | empty, oversized, invalid UTF-8 or JSON, not an object, duplicate keys, unknown member type or missing required member |
| `wrong_type` | `type` is not `webauthn.get` |
| `challenge_mismatch` | challenge is not the canonical 32-byte unpadded base64url action digest |
| `wrong_origin` | origin is not byte-for-byte the expected origin |
| `cross_origin` | `crossOrigin` is true or `topOrigin` is present |
| `unsupported_client_data` | `tokenBinding.status` is `present` |
| `malformed_authenticator_data` | wrong length, or BS without BE |
| `unsupported_authenticator_data` | AT or ED flag set |
| `rp_id_mismatch` | `rpIdHash` is not `sha256(RPID)` |
| `user_not_present` | UP flag clear |
| `user_not_verified` | UV flag clear |
| `unsupported_algorithm` | algorithm is not ES256 |
| `malformed_public_key` | stored SPKI is not an ECDSA P-256 public key |
| `malformed_signature` | signature is empty or over 72 bytes |
| `bad_signature` | signature does not verify |
| `backup_eligible_mismatch` | assertion BE flag differs from the enrolled value |
| `counter_regression` | sign counter did not strictly increase (except 0 to 0) |

## Testing and oracle

`internal/webauthn/webauthntest` is a stdlib-only software authenticator,
test-only and never linked by `cmd/mc` or a non-test package (checked by
`TestS_48_4_ImportGraph`). It makes real `none`, `packed` self-attestation and
packed x5c direct-attestation registrations with controllable UV, UP, BE, BS,
AT, ED, counter, AAGUID, origin, challenge and signature fields. It bypasses
nothing: every assertion still goes through the full verifier.

The tests cross-check a mutation corpus and the committed fixed vectors in
`internal/webauthn/testdata/assertions.json` against go-webauthn (a test-only
dependency), with the COSE key from registration. Documented divergences
where go-webauthn is more lenient: origin normalization (case, default port,
trailing slash), duplicate client-data JSON keys, ED-flagged assertions with
an empty extension map, `topOrigin` with an empty value, `tokenBinding`
status `present`, sign counter regression (go-webauthn reports
`CloneWarning`), algorithm support (go-webauthn verifies ES384 and RS256),
and key representation (go-webauthn verifies with the registered COSE key;
this package checks the stored SPKI). Every other case must agree.
