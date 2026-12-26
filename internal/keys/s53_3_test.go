package keys_test

import (
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func decodeForType(t *testing.T, typ string, body []byte) error {
	t.Helper()
	switch typ {
	case facts.TypeGateRPConfigured:
		_, err := facts.DecodeGateRPConfigured(body)
		return err
	case facts.TypePersonAdded:
		_, err := facts.DecodePersonAdded(body)
		return err
	case facts.TypePersonGitHubLinked:
		_, err := facts.DecodePersonGitHubLinked(body)
		return err
	case facts.TypeCredentialEnrolled:
		_, err := facts.DecodeCredentialEnrolled(body)
		return err
	case facts.TypeCredentialRevoked:
		_, err := facts.DecodeCredentialRevoked(body)
		return err
	case facts.TypeCredentialAsserted:
		_, err := facts.DecodeCredentialAsserted(body)
		return err
	case facts.TypeCredentialCounterRegression:
		_, err := facts.DecodeCredentialCounterRegression(body)
		return err
	case facts.TypeSessionStarted:
		_, err := facts.DecodeSessionStarted(body)
		return err
	case facts.TypeSessionEnded:
		_, err := facts.DecodeSessionEnded(body)
		return err
	default:
		t.Fatalf("unknown event type %q", typ)
		return nil
	}
}

func loadForType(t *testing.T, e *env, all allEvents, typ string) error {
	t.Helper()
	return e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		switch typ {
		case facts.TypeGateRPConfigured:
			_, err = facts.LatestRP(ctx, tx, testOrg)
		case facts.TypePersonAdded:
			_, err = facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
		case facts.TypePersonGitHubLinked:
			_, err = facts.LatestPersonLink(ctx, tx, testOrg, all.personID)
		case facts.TypeCredentialEnrolled:
			_, err = facts.LatestCredentialEnrolled(ctx, tx, testOrg, all.credID)
		case facts.TypeCredentialRevoked:
			_, err = facts.LatestCredentialRevoked(ctx, tx, testOrg, all.credID)
		case facts.TypeCredentialAsserted:
			_, err = facts.CredentialAssertions(ctx, tx, testOrg, all.credID)
		case facts.TypeCredentialCounterRegression:
			_, err = facts.CredentialCounterRegressions(ctx, tx, testOrg, all.credID)
		case facts.TypeSessionStarted:
			_, err = facts.LatestSessionStarted(ctx, tx, testOrg, all.sessionID)
		case facts.TypeSessionEnded:
			_, err = facts.LatestSessionEnded(ctx, tx, testOrg, all.sessionID)
		default:
			t.Fatalf("unknown event type %q", typ)
		}
		return err
	})
}

func TestS_53_3_MalformedAndTamperedRows(t *testing.T) {
	valid := validKeyPayloads(t)

	t.Run("every type malformed payload appended with a bare log", func(t *testing.T) {
		e := newEnv(t)
		bareLog := events.NewLog()
		bareLog.Clock = func() time.Time { return testBase }
		type decoder = func([]byte) error
		cases := make([]struct {
			typ     string
			subject string
			payload any
			decode  decoder
		}, 0, len(valid))
		types := make([]string, 0, len(valid))
		for typ := range valid {
			types = append(types, typ)
		}
		sort.Strings(types)
		for _, typ := range types {
			v := valid[typ]
			d := v.decode
			cases = append(cases, struct {
				typ     string
				subject string
				payload any
				decode  decoder
			}{typ, v.subject, v.payload, d})
		}
		for _, tc := range cases {
			t.Run(tc.typ, func(t *testing.T) {
				validBody := canonicalBody(t, tc.typ, tc.subject, tc.payload)
				if err := tc.decode(validBody); err != nil {
					t.Fatalf("valid fixture failed decode: %v", err)
				}
				base := payloadObject(t, tc.payload)
				keysSorted := make([]string, 0, len(base))
				for k := range base {
					keysSorted = append(keysSorted, k)
				}
				sort.Strings(keysSorted)
				malformed := []struct {
					name string
					obj  map[string]any
				}{
					{"unknown field", func() map[string]any {
						o := payloadObject(t, tc.payload)
						o["extra"] = true
						return o
					}()},
					{"missing field", func() map[string]any {
						o := payloadObject(t, tc.payload)
						delete(o, keysSorted[0])
						return o
					}()},
				}
				for _, m := range malformed {
					t.Run(m.name, func(t *testing.T) {
						var ev events.Event
						err := e.try(func(ctx context.Context, tx pgx.Tx) error {
							evs, err := bareLog.Append(ctx, tx, testOrg, events.Draft{
								Type:    tc.typ,
								Actor:   "app",
								Subject: tc.subject,
								Payload: m.obj,
							})
							if err != nil {
								return err
							}
							ev = evs[0]
							return nil
						})
						if err != nil {
							t.Fatalf("bare log append: %v", err)
						}
						row := e.eventRow(ev.Seq)
						if err := tc.decode(row.Body); err == nil {
							t.Fatalf("strict decoder accepted %s payload for %s", m.name, tc.typ)
						}
					})
				}
			})
		}
	})

	t.Run("every type tampered row fails verified loaders", func(t *testing.T) {
		e := newEnv(t)
		all := setupAll(t, e)
		e.disableEventTriggers()
		types := make([]string, 0, len(all.seqByType))
		for typ := range all.seqByType {
			types = append(types, typ)
		}
		sort.Strings(types)
		for _, typ := range types {
			t.Run(typ, func(t *testing.T) {
				seq := all.seqByType[typ]
				orig := e.eventRow(seq)

				// Hash mismatch.
				flipped := append([]byte(nil), orig.Body...)
				flipped[0] = '['
				if _, err := e.adminPool.Exec(e.ctxOnly(),
					`UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`,
					flipped, testOrg, seq); err != nil {
					t.Fatal(err)
				}
				if err := loadForType(t, e, all, typ); err == nil {
					t.Fatalf("loader accepted hash mismatch for %s", typ)
				}
				e.restoreEvent(seq, orig.Body, orig.Hash)

				// Copied-column mismatch.
				if _, err := e.adminPool.Exec(e.ctxOnly(),
					`UPDATE public.events SET actor = 'forged' WHERE org_id = $1 AND seq = $2`,
					testOrg, seq); err != nil {
					t.Fatal(err)
				}
				if err := loadForType(t, e, all, typ); err == nil {
					t.Fatalf("loader accepted copied-column mismatch for %s", typ)
				}
				if _, err := e.adminPool.Exec(e.ctxOnly(),
					`UPDATE public.events SET actor = $1 WHERE org_id = $2 AND seq = $3`,
					orig.Actor, testOrg, seq); err != nil {
					t.Fatal(err)
				}

				// Recalculated hash with a bad payload.
				bad := mutatePayloadBody(t, orig.Body, func(obj map[string]any) {
					obj["extra"] = true
				})
				e.updateEventBodyAndHash(seq, bad)
				if err := loadForType(t, e, all, typ); err == nil {
					t.Fatalf("loader accepted tampered payload for %s", typ)
				}
				e.restoreEvent(seq, orig.Body, orig.Hash)
			})
		}

		// Wrong writer for a key event is rejected by the verified loader.
		// The database trigger refuses a key event written by mc_signer, so
		// forge the row as the owner with triggers disabled.
		ctx, cancel := e.ctx()
		defer cancel()
		nonce := "signer-nonce"
		if _, err := storetest.AppendForged(ctx, e.adminPool, testOrg, facts.WriterSigner, events.Draft{
			Type:    facts.TypeCredentialAsserted,
			Actor:   "app",
			Subject: all.credID,
			Payload: credAssert(all.credID, all.personID, nonce, 6),
		}); err != nil {
			t.Fatalf("forge signer credential.asserted: %v", err)
		}
		err := e.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.CredentialAssertions(ctx, tx, testOrg, all.credID)
			return err
		})
		expectErrContains(t, err, "unexpected writer")
	})

	t.Run("projection check constraints reject malformed direct SQL", func(t *testing.T) {
		e := newEnv(t)
		stmts := []struct {
			name string
			sql  string
			args []any
		}{
			{"gate_rp uppercase rp", `INSERT INTO public.gate_rp (org_id, rp_id, origin, seq, at) VALUES ('acme', $1, 'https://gate.example.com', 1, now())`, []any{"Gate.example.com"}},
			{"gate_rp http non localhost", `INSERT INTO public.gate_rp (org_id, rp_id, origin, seq, at) VALUES ('acme', 'gate.example.com', $1, 1, now())`, []any{"http://gate.example.com"}},
			{"gate_rp empty rp", `INSERT INTO public.gate_rp (org_id, rp_id, origin, seq, at) VALUES ('acme', '', 'https://gate.example.com', 1, now())`, nil},
			{"persons bad id", `INSERT INTO public.persons (org_id, person_id, roles, added_seq, added_at) VALUES ('acme', $1, ARRAY['member'], 1, now())`, []any{"alice"}},
			{"persons too many roles", `INSERT INTO public.persons (org_id, person_id, roles, added_seq, added_at) VALUES ('acme', 'per_00000000000000000000000000000001', ARRAY['admin', 'member', 'admin'], 1, now())`, nil},
			{"persons unknown role", `INSERT INTO public.persons (org_id, person_id, roles, added_seq, added_at) VALUES ('acme', 'per_00000000000000000000000000000001', ARRAY['superuser'], 1, now())`, nil},
			{"persons removed partial", `INSERT INTO public.persons (org_id, person_id, roles, added_seq, added_at, removed_seq) VALUES ('acme', 'per_00000000000000000000000000000001', ARRAY['member'], 1, now(), 2)`, nil},
			{"person_access bad proposal", `INSERT INTO public.person_access (org_id, person_id, seq, previous_seq, proposal_id, authority_permission, authority_seq, access, at) VALUES ('acme', 'per_00000000000000000000000000000001', 1, 0, 'bad', 'people.propose', 1, '{}', now())`, nil},
			{"repo_identities bad name", `INSERT INTO public.repo_identities (org_id, repo_id, name, seq, at) VALUES ('acme', 1, 'bad/name', 1, now())`, nil},
			{"persons link partial", `INSERT INTO public.persons (org_id, person_id, roles, github_login, added_seq, added_at) VALUES ('acme', 'per_00000000000000000000000000000001', ARRAY['member'], 'alice', 1, now())`, nil},
			{"persons negative github id", `INSERT INTO public.persons (org_id, person_id, roles, github_login, github_id, added_seq, added_at, linked_seq, linked_at) VALUES ('acme', 'per_00000000000000000000000000000001', ARRAY['member'], 'alice', -1, 1, now(), 2, now())`, nil},
			{"credentials bad id", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('acme', 'AQ==', 'per_00000000000000000000000000000001', -7, '\x01', repeat('0', 32), false, 0, 0, 1, now())`, nil},
			{"credentials bad alg", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('acme', 'AQ', 'per_00000000000000000000000000000001', -35, '\x01', repeat('0', 32), false, 0, 0, 1, now())`, nil},
			{"credentials bad aaguid", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('acme', 'AQ', 'per_00000000000000000000000000000001', -7, '\x01', 'ABCD', false, 0, 0, 1, now())`, nil},
			{"credentials sign count range", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('acme', 'AQ', 'per_00000000000000000000000000000001', -7, '\x01', repeat('0', 32), false, 0, 4294967296, 1, now())`, nil},
			{"credentials revoked partial", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at, revoked_at) VALUES ('acme', 'AQ', 'per_00000000000000000000000000000001', -7, '\x01', repeat('0', 32), false, 0, 0, 1, now(), now())`, nil},
			{"credentials empty key", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('acme', 'AQ', 'per_00000000000000000000000000000001', -7, '\x', repeat('0', 32), false, 0, 0, 1, now())`, nil},
			{"nonce empty", `INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('acme', 'AQ', '', 1, 'release', 'dec', now())`, nil},
			{"nonce bad purpose", `INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('acme', 'AQ', 'n', 1, 'other', 'dec', now())`, nil},
			{"nonce sign_in action nonempty", `INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('acme', 'AQ', 'n', 1, 'sign_in', 'dec', now())`, nil},
			{"nonce release action empty", `INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('acme', 'AQ', 'n', 1, 'release', '', now())`, nil},
			{"nonce too long", `INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('acme', 'AQ', repeat('n', 257), 1, 'release', 'dec', now())`, nil},
			{"sessions bad id", `INSERT INTO public.sessions (org_id, session_id, person_id, credential_id, token_hash, created_at, expires_at, started_seq) VALUES ('acme', 's1', 'per_00000000000000000000000000000001', 'AQ', decode(repeat('00', 32), 'hex'), now(), now() + interval '1 hour', 1)`, nil},
			{"sessions short token hash", `INSERT INTO public.sessions (org_id, session_id, person_id, credential_id, token_hash, created_at, expires_at, started_seq) VALUES ('acme', 'ses_00000000000000000000000000000001', 'per_00000000000000000000000000000001', 'AQ', decode(repeat('00', 31), 'hex'), now(), now() + interval '1 hour', 1)`, nil},
			{"sessions expires not after created", `INSERT INTO public.sessions (org_id, session_id, person_id, credential_id, token_hash, created_at, expires_at, started_seq) VALUES ('acme', 'ses_00000000000000000000000000000001', 'per_00000000000000000000000000000001', 'AQ', decode(repeat('00', 32), 'hex'), now(), now(), 1)`, nil},
			{"sessions ended partial", `INSERT INTO public.sessions (org_id, session_id, person_id, credential_id, token_hash, created_at, expires_at, started_seq, ended_at) VALUES ('acme', 'ses_00000000000000000000000000000001', 'per_00000000000000000000000000000001', 'AQ', decode(repeat('00', 32), 'hex'), now(), now() + interval '1 hour', 1, now())`, nil},
		}
		for _, tc := range stmts {
			t.Run(tc.name, func(t *testing.T) {
				err := e.try(func(ctx context.Context, tx pgx.Tx) error {
					_, err := tx.Exec(ctx, tc.sql, tc.args...)
					return err
				})
				if err == nil {
					t.Fatalf("projection accepted %s", tc.name)
				}
			})
		}
	})
}

func TestS_53_3_ConcurrentNonceAndReplay(t *testing.T) {
	e := newEnv(t)
	e.defaultRP()
	person := pid(1)
	e.addPerson(person)
	cf, _ := e.setupCredential(person, testBase.Unix()+86400)
	cid := cf.CredentialID

	// Concurrent same-nonce assertions: exactly one accepted event, nonce row
	// and counter update.
	const workers = 3
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			tx, err := e.appPool.Begin(ctx)
			if err != nil {
				errs <- err
				return
			}
			_, err = e.writer.RecordAssertion(ctx, tx, testOrg, "app", credAssert(cid, person, "race-nonce", 5))
			if err != nil {
				_ = tx.Rollback(context.Background())
				errs <- err
				return
			}
			if err := tx.Commit(ctx); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent same-nonce successes = %d, want 1", ok)
	}
	if got := e.nonceUseCount(cid, "race-nonce"); got != 1 {
		t.Errorf("nonce_uses = %d, want 1", got)
	}
	if got := len(e.eventsBySubject(facts.TypeCredentialAsserted, cid)); got != 1 {
		t.Errorf("asserted events = %d, want 1", got)
	}
	if got := e.getCredential(cid).SignCount; got != 5 {
		t.Errorf("sign_count = %d, want 5", got)
	}

	// Concurrent duplicate github_id link race: one person linked, one event.
	bob, carol := pid(20), pid(21)
	e.addPerson(bob)
	e.addPerson(carol)
	raceLinks := []struct {
		personID string
		login    string
		githubID int64
	}{
		{bob, "bob", 77777},
		{carol, "carol", 77777},
	}
	start = make(chan struct{})
	errs = make(chan error, len(raceLinks))
	for _, l := range raceLinks {
		l := l
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			tx, err := e.appPool.Begin(ctx)
			if err != nil {
				errs <- err
				return
			}
			_, err = e.writer.LinkGitHub(ctx, tx, testOrg, "app", l.personID, l.login, l.githubID)
			if err != nil {
				_ = tx.Rollback(context.Background())
				errs <- err
				return
			}
			if err := tx.Commit(ctx); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	ok = 0
	for err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent duplicate github_id successes = %d, want 1", ok)
	}
	linked := 0
	if e.getPerson(bob).LinkedSeq.Valid {
		linked++
	}
	if e.getPerson(carol).LinkedSeq.Valid {
		linked++
	}
	if linked != 1 {
		t.Errorf("linked persons after race = %d, want 1", linked)
	}
	if got := e.countEvents(facts.TypePersonGitHubLinked); got != 1 {
		t.Errorf("link events = %d, want 1", got)
	}

	// Concurrent duplicate case-insensitive login race.
	dave, erin := pid(22), pid(23)
	e.addPerson(dave)
	e.addPerson(erin)
	raceLogins := []struct {
		personID string
		login    string
		githubID int64
	}{
		{dave, "SameLogin", 10101},
		{erin, "sameLogin", 10102},
	}
	start = make(chan struct{})
	errs = make(chan error, len(raceLogins))
	for _, l := range raceLogins {
		l := l
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			tx, err := e.appPool.Begin(ctx)
			if err != nil {
				errs <- err
				return
			}
			_, err = e.writer.LinkGitHub(ctx, tx, testOrg, "app", l.personID, l.login, l.githubID)
			if err != nil {
				_ = tx.Rollback(context.Background())
				errs <- err
				return
			}
			if err := tx.Commit(ctx); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	ok = 0
	for err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent duplicate login successes = %d, want 1", ok)
	}
	linked = 0
	if e.getPerson(dave).LinkedSeq.Valid {
		linked++
	}
	if e.getPerson(erin).LinkedSeq.Valid {
		linked++
	}
	if linked != 1 {
		t.Errorf("linked persons after login race = %d, want 1", linked)
	}
	if got := e.countEvents(facts.TypePersonGitHubLinked); got != 2 {
		t.Errorf("link events after login race = %d, want 2", got)
	}

	// Replay after concurrency matches the live projections exactly.
	before := e.dumpProjections()
	e.truncateProjections()
	e.replay()
	after := e.dumpProjections()
	for table, rows := range before {
		if strings.Join(rows, "\n") != strings.Join(after[table], "\n") {
			t.Errorf("table %s differs after replay:\nbefore:\n%s\nafter:\n%s",
				table, strings.Join(rows, "\n"), strings.Join(after[table], "\n"))
		}
	}
}
