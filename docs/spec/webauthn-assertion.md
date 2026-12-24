# WebAuthn assertion verification

`internal/webauthn` verifies a WebAuthn authentication assertion over
`authenticatorData || sha256(clientDataJSON)` with a stored ES256 P-256
public key. It is shared by the app and the signer, uses only the Go standard
library, performs no I/O and reads no clock. The contract below is #48's;
enrollment, assertion wire shapes and storage are #53, #54, #56 and #57.

## Inputs and result

```go
func VerifyAssertion(cred Credential, exp Expect, a Assertion) (Result, error)

type Credential struct {
    ID             []byte
    Alg            Alg    // only ES256 (-7)
    PublicKey      []byte // SubjectPublicKeyInfo DER
    BackupEligible bool   // enrolled backup-eligible flag
    SignCount      uint32 // baseline accepted before this assertion
}

type Expect struct {
    RPID      string
    Origin    string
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
```

The verifier does not import `engine`; the caller passes the action digest as
`Expect.Challenge`. It does not decode opaque release assertion JSON.

## Checks in order

Every failure is `*webauthn.Error{Reason}` with a reason from the closed set
below; `errors.Is` works with the exported `Err*` sentinels.

1. **Expectation:** `RPID` and `Origin` must be non-empty (`invalid_expectation`).
2. **Credential ID:** `cred.ID` must be non-empty and equal `a.CredentialID`
   (`credential_mismatch`).
3. **Client data JSON:** non-empty, at most 8 KiB, valid UTF-8, a single JSON
   object with no trailing data. Duplicate top-level keys are refused. Known
   members must have the right JSON type: `type`, `challenge` and `origin` are
   required strings; `crossOrigin`, when present, is a boolean; `topOrigin`,
   when present, is a string; `tokenBinding`, when present, is an object with a
   string `status` of `present`, `supported` or `not-supported`. Unknown
   members are ignored. Any failure here is `malformed_client_data`.
4. **Type:** `type == "webauthn.get"` (`wrong_type`).
5. **Challenge:** canonical unpadded base64url of exactly 32 bytes, compared
   with `Expect.Challenge` in constant time using strict base64url decoding
   (no padding, no standard alphabet, no non-zero trailing bits)
   (`challenge_mismatch`).
6. **Origin:** `origin` equals `Expect.Origin` byte for byte, with no
   normalization, trailing-slash, case-folding or port leniency
   (`wrong_origin`).
7. **Cross-origin:** `crossOrigin == true` or any `topOrigin` member
   (`cross_origin`).
8. **Token binding:** `tokenBinding.status == "present"` is refused
   (`unsupported_client_data`); `supported` and `not-supported` are accepted.
9. **Authenticator data:** at least 37 bytes; the AT flag (attested credential
   data) and the ED flag (extensions) are refused
   (`unsupported_authenticator_data`); the length must then be exactly 37
   bytes (`malformed_authenticator_data`); the RP ID hash must equal
   `sha256(Expect.RPID)` in constant time (`rp_id_mismatch`); UP must be set
   (`user_not_present`); UV must be set (`user_not_verified`); BS without BE
   is malformed (`malformed_authenticator_data`). RFU bits are ignored.
10. **Algorithm:** only `Alg == ES256` (-7) is accepted
    (`unsupported_algorithm`).
11. **Public key:** `PublicKey` must parse as SubjectPublicKeyInfo DER to an
    ECDSA key on P-256 (`malformed_public_key`).
12. **Signature:** non-empty and at most 72 bytes
    (`malformed_signature`), then `ecdsa.VerifyASN1` (strict DER) over
    `sha256(authenticatorData || sha256(clientDataJSON))` with the stored key
    (`bad_signature`).
13. **Backup eligibility:** the BE flag equals `cred.BackupEligible`
    (`backup_eligible_mismatch`).
14. **Sign counter, checked last:** stored 0 and new 0 means the authenticator
    keeps no counter and is accepted. A new value strictly greater than the
    stored one is accepted and returned in `Result.SignCount`. Anything else —
    equal non-zero values, a lower value, or a non-zero stored value followed
    by 0 — is `counter_regression`. Because it is checked last, a regressed
    counter with a bad signature reports `bad_signature`, and `counter_regression`
    only describes an otherwise valid assertion. The caller passes as baseline
    the counter accepted before this assertion and decides what to record;
    auto-revocation is not this package's job.

## Reason codes

| Reason | Meaning |
| --- | --- |
| `invalid_expectation` | empty RP ID or origin |
| `credential_mismatch` | empty credential ID or assertion credential ID differs |
| `malformed_client_data` | invalid/oversized client data, duplicate keys, bad member types or missing required member |
| `wrong_type` | client data type is not `webauthn.get` |
| `challenge_mismatch` | challenge is not canonical base64url of 32 bytes equal to the action digest |
| `wrong_origin` | origin is not byte-for-byte equal to the expected origin |
| `cross_origin` | `crossOrigin` true or `topOrigin` present |
| `unsupported_client_data` | `tokenBinding.status == "present"` |
| `malformed_authenticator_data` | short, trailing, or BS-without-BE authenticator data |
| `unsupported_authenticator_data` | AT or ED flag set in an assertion |
| `rp_id_mismatch` | RP ID hash does not match `sha256(RPID)` |
| `user_not_present` | UP flag clear |
| `user_not_verified` | UV flag clear |
| `unsupported_algorithm` | credential algorithm is not ES256 |
| `malformed_public_key` | SPKI does not parse to a P-256 ECDSA key |
| `malformed_signature` | empty or over-72-byte ES256 signature |
| `bad_signature` | signature does not verify under its key |
| `backup_eligible_mismatch` | assertion BE flag differs from the enrolled value |
| `counter_regression` | sign counter is neither 0/0 nor a strict increase |

## Tests and the software authenticator

`internal/webauthn/webauthntest` is a test-only standard-library software
authenticator with a deterministic CBOR encoder. It produces real `none` and
`packed` self-attestation registrations and real signed assertions with
controllable UV/UP/BE/BS/AT/ED flags, AAGUID, curve, counter, origin,
challenge and malformed or corrupted fields. It is not a bypass: it signs real
assertions the full verifier checks. Import-graph tests keep it out of `cmd/mc`
and every non-test package and keep `internal/webauthn` and `webauthntest`
standard-library only.

Go's `github.com/go-webauthn/webauthn` v0.18.2 is a test-only oracle in an
external test package, not linked by any binary. Its role is the app's
registration ceremony and this cross-check; assertions are verified by
`internal/webauthn` in both app and signer. The cross-check runs a mutation
corpus plus committed fixed vectors in `internal/webauthn/testdata/assertions.json`.
Where go-webauthn is more lenient, the case and vector say so explicitly:

- **Origin matching:** go-webauthn compares scheme and host case-insensitively,
  ignores a trailing slash and strips default ports; this package requires the
  exact origin bytes.
- **Counter:** go-webauthn accepts a non-increasing counter and sets
  `CloneWarning`; this package refuses `counter_regression`, checked last.
- **Duplicate JSON keys:** go-webauthn's JSON decoder accepts duplicates (the
  last wins); this package refuses them before comparing any member.
- **ED/extensions:** go-webauthn accepts an ED-flagged assertion with a valid
  empty CBOR extension map; this package refuses any ED flag because no
  extensions are requested.
- **`topOrigin`:** go-webauthn ignores an empty `topOrigin`; this package
  refuses any `topOrigin` member.
- **`tokenBinding`:** go-webauthn checks only that `status` is a known value;
  this package refuses `status == "present"`.
- **Algorithms:** go-webauthn verifies ES384 and RS256; this package accepts
  only ES256/P-256 in v0.1 (open item for RS256 Windows Hello and EdDSA).

Every case without a listed divergence must agree between the two verifiers.
