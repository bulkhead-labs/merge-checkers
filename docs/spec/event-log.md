# Event log specification

The event log is an append-only, hash-chained record per org. Every event is
one versioned JSON envelope canonicalized with RFC 8785 (JCS) in Go and stored
as those exact bytes in `events.body`. The hash is computed over those bytes,
never over a `jsonb` round-trip: `jsonb` reorders keys and rewrites numbers.

## Envelope

```json
{"v":1,"org":"...","seq":1,"at":"2026-12-19T12:00:00.000000Z","type":"pr.opened","actor":"...","subject":"...","writer":"mc_app","payload":{}}
```

| Field | Rule |
| --- | --- |
| `v` | Integer `1`. |
| `org` | UTF-8 string, 1 to 255 bytes, no control characters. |
| `seq` | Integer, starts at `1` per org, strictly increasing by one. |
| `at` | UTC timestamp with exactly 6 fractional digits: `2006-01-02T15:04:05.000000Z`, the precision of `timestamptz`. |
| `type` | Matches `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`. |
| `actor` | UTF-8 string, no control characters. May be empty. |
| `subject` | UTF-8 string, no control characters. May be empty. |
| `writer` | UTF-8 role name, 1 to 63 bytes, no control characters. Set by the database session user when appended. |
| `payload` | A JSON object. |

The payload and all strings must be valid UTF-8 (invalid bytes are refused,
never replaced with U+FFFD). Payload numbers must be integers with
`|n| <= 2^53`; floats, exponents, decimals and larger integers are refused.
Duplicate object keys are refused. A canonical body is at most 1 MiB
(1048576 bytes).

Canonicalization sorts object keys by UTF-16 code units, emits no whitespace
and uses the shortest escapes required by RFC 8785, as implemented by
`internal/jcs`.

## Hash chain

For the first event of an org (`seq = 1`), `prev_hash` is 32 zero bytes. For
every event:

```
hash = sha256(prev_hash || body)
```

`body` is the canonical JSON bytes of the envelope. `org` and `seq` are inside
the hashed body, so a row cannot be reordered within an org or copied into
another org.

The `events` table stores `body` plus copies of `org`, `seq`, `at`, `type`,
`actor`, `subject` and `writer` for indexing. A database trigger locks the
org's head row, refuses a row whose `seq` is not `head.seq + 1`, whose
`prev_hash` is not `head.hash`, whose `hash` is not `sha256(prev_hash || body)`,
whose `writer` is not `session_user`, whose session user may not append that
event type (matrix under Append-only), or whose copied columns differ from the
body, and advances the head in the same transaction. The copied columns are
checked against `convert_from(body, 'UTF8')::jsonb` for consistency only;
nothing that gets hashed is re-serialized by Postgres.

## Append-only

The insert trigger maps the database session user (`writer`) to the event
types it may append:

| Writer | May append |
| --- | --- |
| `mc_worker` | `run.recorded`, `verdict.recorded` only |
| `mc_signer` | `signer.*` only (at least one non-empty segment after `signer.`) |
| `mc_app` | everything except `signer.*` |
| anyone else (including `mc_owner`, other roles and `PUBLIC`) | nothing |

`key.recovery_*` events planned in #198 are therefore refused for `mc_worker`
and allowed for `mc_app` without another migration.

`mc_app` and `mc_signer` have `SELECT, INSERT` on `events`, `SELECT` on
`event_heads` and `signer_facts`, and `EXECUTE` on `mc_lock_head`. `mc_worker`
has `SELECT, INSERT` on `events` and `EXECUTE` on `mc_lock_head` and
`mc_lock_decision` (a `SECURITY DEFINER` row lock on `decisions`); it gets
nothing on `event_heads` or `signer_facts`. `mc_signer` has no write grant on
any projection table; signer-written facts are read through the
`signer_facts` view over `events`.

`UPDATE`, `DELETE` and `TRUNCATE` on `events`, and `DELETE`/`TRUNCATE` on
`event_heads`, are refused by triggers even for the owner and when
`session_replication_role = replica` (`ENABLE ALWAYS`). Event head `seq` may
only increase. `event_heads` carries the last sequence and hash so tail
truncation is detectable.

## Projections and batch finalizers

Projectors registered on the log run in the same transaction as the append,
after each verified event, and the same projector set rebuilds projections
with `events.Replay`. A projector may also implement `events.BatchFinalizer`
(`Finalize(ctx, tx, org, batch)`): it runs once after all the drafts of one
`Append` call have been projected, receiving exactly that call's events, and
once after the last event of a `Replay` with a nil batch. A failure rolls back
the whole append or replay. Pairing rules checked there are therefore enforced
per `Append` call, which is stricter than "same transaction" when a caller
issues several `Append` calls inside one transaction. The v2 `person.added`
followed by `person.roles_set` rule (`internal/keys`) uses this hook.

## Verification

`mc audit verify [--org ORG] [--dsn CONNINFO]` reads one snapshot per org under
`REPEATABLE READ, READ ONLY`, walks the log in sequence order and checks, in
this order:

1. `seq` is the expected next sequence (`seq_gap`);
2. `prev_hash` equals the previous row's hash (`prev_hash_mismatch`);
3. `hash` equals `sha256(prev_hash || body)` (`hash_mismatch`);
4. `body` decodes strictly (exact fields, `v == 1`, valid payload, no duplicate
   keys, integer range) and re-marshals byte-for-byte; a non-canonical body is
   `not_canonical`, any other decode failure is `invalid_body`;
5. the copied columns equal the decoded envelope (`column_mismatch`, which also
   catches cross-org splices).

Then it compares the last row and hash with the head row:

- missing head row: `head_missing` (first bad seq 0);
- head ahead of the last row: `tail_truncated` (first bad seq is the first
  missing sequence);
- head behind the last row, or same sequence with a different hash:
  `head_mismatch`.

Without `--dsn` the command reads libpq `PG*` environment variables. A DSN
containing `password`, `passfile`, `service` or `servicefile`, or
`PGPASSWORD`, `PGPASSFILE`, `PGSERVICE` or `PGSERVICEFILE` set, is refused
with exit 2: no passwords in flags or environment. A password read from the
default `~/.pgpass` is discarded and never used for authentication. Output is
one line per org:

```
ok org="acme" events=4 head=<64 hex chars>
FAIL org="acme" first_bad_seq=7 reason=hash_mismatch
```

Exit code is 0 when every org is OK, 1 when any org fails, and 2 for usage,
password or connection errors. The command never prints body contents.

## Threat statement

The head row catches tail truncation by someone who can bypass the insert
trigger or disable triggers but does not rewrite the head. Someone who can
rewrite both the log and the head rows consistently is caught by the off-host
anchor (the heartbeat carries the chain head), which is out of scope here.

The writer-to-event-type restriction is keyed on `session_user` and database
roles have no passwords today. The accepted D2 recommendation for #152 is to
make Postgres accept each service only as its own role; until that lands, the
`mc_worker` role (M2, #209) is an application-level restriction that limits
mistakes and prepares the boundary, not a full security boundary against a
hosted worker that can authenticate as `mc_app`.

## Test vectors

Each vector gives the envelope, the previous hash, the canonical body as hex
and the resulting hash as hex. The same vectors are in
`internal/events/testdata/vectors.json`, which the tests read.

### genesis-unicode

Envelope:

```json
{"v":1,"org":"acme","seq":1,"at":"2026-12-19T12:00:00.000000Z","type":"fixture.added","actor":"alice","subject":"s1","writer":"mc_app","payload":{"z":[true,null,-42,9007199254740992],"a":"café € 😀","nested":{"b":2,"a":1}}}
```

- `prev_hash`: `0000000000000000000000000000000000000000000000000000000000000000`
- `body_hex`: `7b226163746f72223a22616c696365222c226174223a22323032362d31322d31395431323a30303a30302e3030303030305a222c226f7267223a2261636d65222c227061796c6f6164223a7b2261223a22636166c3a920e282ac20f09f9880222c226e6573746564223a7b2261223a312c2262223a327d2c227a223a5b747275652c6e756c6c2c2d34322c393030373139393235343734303939325d7d2c22736571223a312c227375626a656374223a227331222c2274797065223a22666978747572652e6164646564222c2276223a312c22777269746572223a226d635f617070227d`
- `hash_hex`: `dfd5743cc2613651a6a3ff480fc319dde0b3f52fb03cf4443873f1d499ea8ef6`

### second-event-nested

Envelope:

```json
{"v":1,"org":"acme","seq":2,"at":"2026-12-19T12:00:00.000001Z","type":"signer.fact","actor":"signer","subject":"sf-1","writer":"mc_signer","payload":{"kind":"settled","n":7,"evidence":{"sha256":"00ff","lines":[1,2,3]}}}
```

- `prev_hash`: `dfd5743cc2613651a6a3ff480fc319dde0b3f52fb03cf4443873f1d499ea8ef6`
- `body_hex`: `7b226163746f72223a227369676e6572222c226174223a22323032362d31322d31395431323a30303a30302e3030303030315a222c226f7267223a2261636d65222c227061796c6f6164223a7b2265766964656e6365223a7b226c696e6573223a5b312c322c335d2c22736861323536223a2230306666227d2c226b696e64223a22736574746c6564222c226e223a377d2c22736571223a322c227375626a656374223a2273662d31222c2274797065223a227369676e65722e66616374222c2276223a312c22777269746572223a226d635f7369676e6572227d`
- `hash_hex`: `c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6`

### escaped-controls

Envelope:

```json
{"v":1,"org":"org-1","seq":1,"at":"2026-12-19T23:59:59.999999Z","type":"pr.opened","actor":"agent","subject":"","writer":"mc_app","payload":{"text":"line\n\"quote\"\\","empty":{}}}
```

- `prev_hash`: `0000000000000000000000000000000000000000000000000000000000000000`
- `body_hex`: `7b226163746f72223a226167656e74222c226174223a22323032362d31322d31395432333a35393a35392e3939393939395a222c226f7267223a226f72672d31222c227061796c6f6164223a7b22656d707479223a7b7d2c2274657874223a226c696e655c6e5c2271756f74655c225c5c227d2c22736571223a312c227375626a656374223a22222c2274797065223a2270722e6f70656e6564222c2276223a312c22777269746572223a226d635f617070227d`
- `hash_hex`: `74b37363ecd179ade52fddd3074b0847483e2525a98d418bb9d56ac6eba3df5b`
