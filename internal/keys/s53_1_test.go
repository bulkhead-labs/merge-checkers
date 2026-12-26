package keys_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type allEvents struct {
	personID   string
	credID     string
	sessionID  string
	token      string
	cred       facts.CredentialEnrolled
	seqByType  map[string]int64
	seqSubject map[int64]string
}

// setupAll writes one valid event of each key event type.
func setupAll(t *testing.T, e *env) allEvents {
	t.Helper()
	out := allEvents{
		personID:   pid(1),
		sessionID:  sid(1),
		token:      "session-token-plaintext-1",
		seqByType:  map[string]int64{},
		seqSubject: map[int64]string{},
	}
	record := func(ev events.Event) {
		out.seqByType[ev.Type] = ev.Seq
		out.seqSubject[ev.Seq] = ev.Subject
	}
	record(e.configureRP(testRP, testOrigin))
	record(e.addPerson(out.personID, facts.RoleAdmin, facts.RoleMember))
	record(e.linkGitHub(out.personID, "alice", 12345))
	auth := newAuth(t, webauthntest.Options{})
	out.cred = makeCredential(t, auth, false, out.personID, testBase.Unix()+86400)
	out.credID = out.cred.CredentialID
	record(e.enroll(out.cred))
	record(e.assert(credAssert(out.credID, out.personID, "nonce-a", 0)))
	record(e.assert(credAssert(out.credID, out.personID, "nonce-b", 5)))
	record(e.regression(facts.CredentialCounterRegression{
		CredentialID:       out.credID,
		PersonID:           out.personID,
		Nonce:              "nonce-reg",
		PresentedSignCount: 4,
		StoredSignCount:    5,
		Purpose:            facts.PurposeRelease,
		Action:             "dec_release",
	}))
	startSession := facts.SessionStarted{
		SessionID:    out.sessionID,
		PersonID:     out.personID,
		CredentialID: out.credID,
		TokenHash:    counterHash(out.token),
		ExpiresAt:    e.clock.Unix() + 3600,
	}
	record(e.txSessionStart(startSession))
	record(e.txSessionEnd(out.sessionID))
	record(e.revoke(out.credID))
	return out
}

func (e *env) txSessionStart(p facts.SessionStarted) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.StartSession(ctx, tx, testOrg, "app", p)
		return err
	})
	return ev
}

func (e *env) txSessionEnd(sessionID string) events.Event {
	e.t.Helper()
	var ev events.Event
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		var err error
		ev, err = e.writer.EndSession(ctx, tx, testOrg, "app", sessionID)
		return err
	})
	return ev
}

func canonicalBody(t *testing.T, typ, subject string, payload any) []byte {
	t.Helper()
	body, err := events.CanonicalBody(events.Envelope{
		V:       events.Version,
		Org:     testOrg,
		Seq:     1,
		At:      testBase.Format(events.AtLayout),
		Type:    typ,
		Actor:   "app",
		Subject: subject,
		Writer:  facts.WriterApp,
		Payload: payload,
	})
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	return body
}

func payloadObject(t *testing.T, payload any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("decode payload object: %v", err)
	}
	return obj
}

func validKeyPayloads(t *testing.T) map[string]struct {
	subject string
	payload any
	decode  func([]byte) error
} {
	t.Helper()
	auth := newAuth(t, webauthntest.Options{})
	cf := makeCredential(t, auth, false, pid(1), testBase.Unix()+3600)
	m := map[string]struct {
		subject string
		payload any
		decode  func([]byte) error
	}{
		facts.TypeGateRPConfigured: {
			subject: testRP,
			payload: facts.GateRPConfigured{RPID: testRP, Origin: testOrigin},
			decode: func(b []byte) error {
				_, err := facts.DecodeGateRPConfigured(b)
				return err
			},
		},
		facts.TypePersonAdded: {
			subject: pid(1),
			payload: facts.PersonAdded{PersonID: pid(1), Roles: []string{facts.RoleAdmin, facts.RoleMember}},
			decode: func(b []byte) error {
				_, err := facts.DecodePersonAdded(b)
				return err
			},
		},
		facts.TypePersonGitHubLinked: {
			subject: pid(1),
			payload: facts.PersonGitHubLinked{PersonID: pid(1), GitHubLogin: "alice", GitHubID: 12345},
			decode: func(b []byte) error {
				_, err := facts.DecodePersonGitHubLinked(b)
				return err
			},
		},
		facts.TypeCredentialEnrolled: {
			subject: cf.CredentialID,
			payload: cf,
			decode: func(b []byte) error {
				_, err := facts.DecodeCredentialEnrolled(b)
				return err
			},
		},
		facts.TypeCredentialRevoked: {
			subject: cf.CredentialID,
			payload: facts.CredentialRevoked{CredentialID: cf.CredentialID},
			decode: func(b []byte) error {
				_, err := facts.DecodeCredentialRevoked(b)
				return err
			},
		},
		facts.TypeCredentialAsserted: {
			subject: cf.CredentialID,
			payload: credAssert(cf.CredentialID, pid(1), "nonce-1", 5),
			decode: func(b []byte) error {
				_, err := facts.DecodeCredentialAsserted(b)
				return err
			},
		},
		facts.TypeCredentialCounterRegression: {
			subject: cf.CredentialID,
			payload: facts.CredentialCounterRegression{
				CredentialID:       cf.CredentialID,
				PersonID:           pid(1),
				Nonce:              "nonce-2",
				PresentedSignCount: 4,
				StoredSignCount:    5,
				Purpose:            facts.PurposeRelease,
				Action:             "dec_release",
			},
			decode: func(b []byte) error {
				_, err := facts.DecodeCredentialCounterRegression(b)
				return err
			},
		},
		facts.TypeSessionStarted: {
			subject: sid(1),
			payload: facts.SessionStarted{
				SessionID:    sid(1),
				PersonID:     pid(1),
				CredentialID: cf.CredentialID,
				TokenHash:    counterHash("token"),
				ExpiresAt:    testBase.Unix() + 3600,
			},
			decode: func(b []byte) error {
				_, err := facts.DecodeSessionStarted(b)
				return err
			},
		},
		facts.TypeSessionEnded: {
			subject: sid(1),
			payload: facts.SessionEnded{SessionID: sid(1)},
			decode: func(b []byte) error {
				_, err := facts.DecodeSessionEnded(b)
				return err
			},
		},
	}
	// Smoke-check every valid fixture decodes.
	for typ, tc := range m {
		body := canonicalBody(t, typ, tc.subject, tc.payload)
		if err := tc.decode(body); err != nil {
			t.Fatalf("valid %s fixture failed decode: %v", typ, err)
		}
	}
	return m
}

func TestS_53_1_RowChecksAndStrictDecode(t *testing.T) {
	e := newEnv(t)
	valid := validKeyPayloads(t)

	t.Run("malformed payloads fail strict decoders", func(t *testing.T) {
		cases := []struct {
			name string
			typ  string
			body func(t *testing.T, typ, subject string, payload any) []byte
		}{
			{"missing field", facts.TypePersonAdded, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				delete(obj, "roles")
				return canonicalBody(t, typ, subject, obj)
			}},
			{"unknown field", facts.TypePersonAdded, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["extra"] = true
				return canonicalBody(t, typ, subject, obj)
			}},
			{"null bool", facts.TypeCredentialEnrolled, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["backup_eligible"] = nil
				return canonicalBody(t, typ, subject, obj)
			}},
			{"string bool", facts.TypeCredentialEnrolled, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["backup_eligible"] = "false"
				return canonicalBody(t, typ, subject, obj)
			}},
			{"null int", facts.TypeCredentialAsserted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["sign_count"] = nil
				return canonicalBody(t, typ, subject, obj)
			}},
			{"string int", facts.TypeSessionStarted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["expires_at"] = "1766200000"
				return canonicalBody(t, typ, subject, obj)
			}},
			{"null string", facts.TypeCredentialAsserted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["action"] = nil
				return canonicalBody(t, typ, subject, obj)
			}},
			{"control character nonce", facts.TypeCredentialAsserted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["nonce"] = "bad\nnonce"
				return canonicalBody(t, typ, subject, obj)
			}},
			{"non canonical base64url padded", facts.TypeCredentialAsserted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["credential_id"] = subject + "="
				return canonicalBody(t, typ, subject, obj)
			}},
			{"alg not ES256", facts.TypeCredentialEnrolled, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["alg"] = -35
				return canonicalBody(t, typ, subject, obj)
			}},
			{"bad aaguid uppercase", facts.TypeCredentialEnrolled, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["aaguid"] = strings.ToUpper(obj["aaguid"].(string))
				return canonicalBody(t, typ, subject, obj)
			}},
			{"roles not sorted", facts.TypePersonAdded, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["roles"] = []string{"member", "admin"}
				return canonicalBody(t, typ, subject, obj)
			}},
			{"action present for sign_in", facts.TypeCredentialAsserted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["purpose"] = "sign_in"
				obj["action"] = "not-empty"
				return canonicalBody(t, typ, subject, obj)
			}},
			{"sign count over range", facts.TypeCredentialAsserted, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["sign_count"] = int64(4294967296)
				return canonicalBody(t, typ, subject, obj)
			}},
			{"http origin non localhost", facts.TypeGateRPConfigured, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["origin"] = "http://gate.example.com"
				return canonicalBody(t, typ, subject, obj)
			}},
			{"non regression payload", facts.TypeCredentialCounterRegression, func(t *testing.T, typ, subject string, payload any) []byte {
				obj := payloadObject(t, payload)
				obj["presented_sign_count"] = 6
				return canonicalBody(t, typ, subject, obj)
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				base := valid[tc.typ]
				body := tc.body(t, tc.typ, base.subject, base.payload)
				if err := base.decode(body); err == nil {
					t.Fatalf("decoder accepted %s", tc.name)
				}
			})
		}
		t.Run("out of range integer rejected by envelope", func(t *testing.T) {
			// 9007199254740993 > 2^53 is rejected before a payload decodes.
			base := valid[facts.TypeCredentialAsserted]
			raw, _ := json.Marshal(base.payload)
			raw = bytes.Replace(raw, []byte(`"sign_count":5`), []byte(`"sign_count":9007199254740993`), 1)
			var obj map[string]any
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&obj); err != nil {
				t.Fatal(err)
			}
			if _, err := events.CanonicalBody(events.Envelope{
				V: events.Version, Org: testOrg, Seq: 1, At: testBase.Format(events.AtLayout),
				Type: facts.TypeCredentialAsserted, Actor: "app", Subject: base.subject, Writer: facts.WriterApp, Payload: obj,
			}); err == nil {
				t.Fatal("envelope accepted integer over 2^53")
			}
		})
	})

	t.Run("bare log malformed rows fail decoders and projectors", func(t *testing.T) {
		// A bare log records the malformed payload; the strict decoder rejects it.
		badDraft := events.Draft{
			Type:    facts.TypeCredentialAsserted,
			Actor:   "app",
			Subject: valid[facts.TypeCredentialAsserted].subject,
			Payload: map[string]any{
				"credential_id": valid[facts.TypeCredentialAsserted].subject,
				"person_id":     pid(1),
				"nonce":         "n",
				"sign_count":    int64(1),
				"purpose":       facts.PurposeRelease,
				"action":        "dec",
				"extra":         true,
			},
		}
		var badSeq int64
		e.tx(func(ctx context.Context, tx pgx.Tx) error {
			evs, err := events.NewLog().Append(ctx, tx, testOrg, badDraft)
			if err != nil {
				return err
			}
			badSeq = evs[0].Seq
			return nil
		})
		row := e.eventRow(badSeq)
		if _, err := facts.DecodeCredentialAsserted(row.Body); err == nil {
			t.Fatal("strict decoder accepted unknown field")
		}
		// Appending the malformed draft through keys projectors is refused and
		// rolls back without adding an event.
		before := e.countEvents(facts.TypeCredentialAsserted)
		err := e.try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.log.Append(ctx, tx, testOrg, badDraft)
			return err
		})
		if err == nil {
			t.Fatal("projector accepted malformed payload")
		}
		if got := e.countEvents(facts.TypeCredentialAsserted); got != before {
			t.Fatalf("malformed append changed event count %d -> %d", before, got)
		}
	})

	t.Run("tampered stored rows fail verified loaders", func(t *testing.T) {
		e2 := newEnv(t)
		all := setupAll(t, e2)
		seq := all.seqByType[facts.TypePersonAdded]
		orig := e2.eventRow(seq)
		e2.disableEventTriggers()

		// Hash mismatch: flip body bytes without updating hash.
		flipped := append([]byte(nil), orig.Body...)
		flipped[0] = '['
		if _, err := e2.adminPool.Exec(e2.ctxOnly(),
			`UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`,
			flipped, testOrg, seq); err != nil {
			t.Fatal(err)
		}
		err := e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "row hash")
		e2.restoreEvent(seq, orig.Body, orig.Hash)

		// prev_hash mismatch is caught by the same hash check.
		wrongPrev := bytes.Repeat([]byte{0x11}, 32)
		if _, err := e2.adminPool.Exec(e2.ctxOnly(),
			`UPDATE public.events SET prev_hash = $1 WHERE org_id = $2 AND seq = $3`,
			wrongPrev, testOrg, seq); err != nil {
			t.Fatal(err)
		}
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "row hash")
		if _, err := e2.adminPool.Exec(e2.ctxOnly(),
			`UPDATE public.events SET prev_hash = $1 WHERE org_id = $2 AND seq = $3`,
			orig.PrevHash, testOrg, seq); err != nil {
			t.Fatal(err)
		}

		// Copied column mismatch.
		if _, err := e2.adminPool.Exec(e2.ctxOnly(),
			`UPDATE public.events SET actor = 'forged' WHERE org_id = $1 AND seq = $2`,
			testOrg, seq); err != nil {
			t.Fatal(err)
		}
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "columns")
		if _, err := e2.adminPool.Exec(e2.ctxOnly(),
			`UPDATE public.events SET actor = $1 WHERE org_id = $2 AND seq = $3`,
			orig.Actor, testOrg, seq); err != nil {
			t.Fatal(err)
		}

		// Non-canonical body with a matching hash.
		nonCanon := bytes.Replace(orig.Body, []byte(`"v":1`), []byte(`"v": 1`), 1)
		e2.updateEventBodyAndHash(seq, nonCanon)
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "not canonical")
		e2.restoreEvent(seq, orig.Body, orig.Hash)

		// Duplicate keys with a matching hash.
		dupKeys := bytes.Replace(orig.Body, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1)
		e2.updateEventBodyAndHash(seq, dupKeys)
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "duplicate")
		e2.restoreEvent(seq, orig.Body, orig.Hash)

		// Invalid UTF-8 body with a matching hash.
		badUTF8 := bytes.Replace(orig.Body, []byte(`"actor":"init"`), []byte("\"actor\":\"init\xff\""), 1)
		e2.updateEventBodyAndHash(seq, badUTF8)
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "invalid UTF-8")
		e2.restoreEvent(seq, orig.Body, orig.Hash)

		// Recalculated hash with a bad payload is still rejected by the
		// strict payload decoder.
		badPayload := mutatePayloadBody(t, orig.Body, func(obj map[string]any) {
			obj["extra"] = true
		})
		e2.updateEventBodyAndHash(seq, badPayload)
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, all.personID)
			return err
		})
		expectErrContains(t, err, "payload")
		e2.restoreEvent(seq, orig.Body, orig.Hash)

		// Wrong writer: the database refuses a person.added appended as
		// mc_signer, so forge the row as the owner with triggers disabled to
		// keep the loader check covered.
		signerPerson := pid(77)
		ctx, cancel := e2.ctx()
		defer cancel()
		if _, err := storetest.AppendForged(ctx, e2.adminPool, testOrg, facts.WriterSigner, events.Draft{
			Type:    facts.TypePersonAdded,
			Actor:   "init",
			Subject: signerPerson,
			Payload: facts.PersonAdded{PersonID: signerPerson, Roles: []string{facts.RoleMember}},
		}); err != nil {
			t.Fatalf("forge signer person.added: %v", err)
		}
		err = e2.readTx(func(ctx context.Context, tx pgx.Tx) error {
			_, err := facts.LatestPersonAdded(ctx, tx, testOrg, signerPerson)
			return err
		})
		expectErrContains(t, err, "unexpected writer")
	})
}

func TestS_53_1_ProjectionsSameTransaction(t *testing.T) {
	e := newEnv(t)
	all := setupAll(t, e)
	before := e.dumpProjections()
	beforeHead := e.eventHeadSeq()

	// A later constraint failure in a multi-event append rolls back every
	// event, projection row and the head.
	auth := newAuth(t, webauthntest.Options{})
	cf := makeCredential(t, auth, false, all.personID, testBase.Unix()+100000)
	d1, err := keys.DraftPersonAdded("app", pid(2), []string{facts.RoleMember})
	mustNoErr(t, err)
	d2, err := keys.DraftCredentialEnrolled("app", cf)
	mustNoErr(t, err)
	d3, err := keys.DraftCredentialEnrolled("app", cf) // duplicate credential id in same append
	mustNoErr(t, err)
	d1.At = testBase.Add(24 * time.Hour)
	d2.At = d1.At.Add(time.Second)
	d3.At = d2.At.Add(time.Second)
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, d1, d2, d3)
		return err
	})
	if err == nil {
		t.Fatal("duplicate credential id in same append succeeded")
	}
	if got := e.eventHeadSeq(); got != beforeHead {
		t.Errorf("head seq after rollback = %d, want %d", got, beforeHead)
	}
	if got := e.countEvents(facts.TypePersonAdded); got != 1 {
		t.Errorf("person.added events = %d, want 1", got)
	}
	after := e.dumpProjections()
	for table, rows := range before {
		if strings.Join(rows, "\n") != strings.Join(after[table], "\n") {
			t.Errorf("table %s changed after rolled back append", table)
		}
	}

	// A successful multi-event append projects all rows atomically.
	d4, err := keys.DraftPersonAdded("app", pid(3), []string{facts.RoleMember})
	mustNoErr(t, err)
	d5, err := keys.DraftPersonGitHubLinked("app", pid(3), "bob", 54321)
	mustNoErr(t, err)
	d4.At = testBase.Add(48 * time.Hour)
	d5.At = d4.At.Add(time.Second)
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, d4, d5)
		return err
	})
	person := e.getPerson(pid(3))
	if person.GithubLogin.String != "bob" || person.GithubID.Int64 != 54321 || !person.LinkedSeq.Valid {
		t.Errorf("multi-event person projection = %+v", person)
	}
	if got := e.eventHeadSeq(); got != beforeHead+2 {
		t.Errorf("head seq = %d, want %d", got, beforeHead+2)
	}

	// A failing projector on an otherwise valid draft rolls back too.
	badDraft := events.Draft{
		Type:    facts.TypeSessionEnded,
		Actor:   "app",
		Subject: sid(99),
		Payload: facts.SessionEnded{SessionID: sid(99)},
	}
	beforeHead = e.eventHeadSeq()
	err = e.try(func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.log.Append(ctx, tx, testOrg, badDraft)
		return err
	})
	if err == nil {
		t.Fatal("session.ended for missing session succeeded")
	}
	if got := e.eventHeadSeq(); got != beforeHead {
		t.Errorf("head seq after projector failure = %d, want %d", got, beforeHead)
	}
}

func (e *env) eventHeadSeq() int64 {
	e.t.Helper()
	var seq int64
	if err := e.adminPool.QueryRow(e.ctxOnly(),
		`SELECT seq FROM public.event_heads WHERE org_id = $1`, testOrg).Scan(&seq); err != nil {
		e.t.Fatalf("event head: %v", err)
	}
	return seq
}

func TestS_53_1_ReplayRebuildsProjections(t *testing.T) {
	e := newEnv(t)
	setupAll(t, e)
	before := e.dumpProjections()
	for table, rows := range before {
		if len(rows) == 0 {
			t.Fatalf("projection table %s is empty before replay", table)
		}
	}
	e.truncateProjections()
	afterTruncate := e.dumpProjections()
	for table, rows := range afterTruncate {
		if len(rows) != 0 {
			t.Fatalf("table %s not empty after truncate", table)
		}
	}
	e.replay()
	after := e.dumpProjections()
	for table, rows := range before {
		if strings.Join(rows, "\n") != strings.Join(after[table], "\n") {
			t.Errorf("table %s differs after replay:\nbefore:\n%s\nafter:\n%s",
				table, strings.Join(rows, "\n"), strings.Join(after[table], "\n"))
		}
	}

	// A tampered log fails replay and leaves the tables empty after rollback.
	e.truncateProjections()
	tamperSeq := int64(3) // person.github_linked
	orig := e.eventRow(tamperSeq)
	e.disableEventTriggers()
	flipped := append([]byte(nil), orig.Body...)
	flipped[0] = '['
	if _, err := e.adminPool.Exec(e.ctxOnly(),
		`UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`,
		flipped, testOrg, tamperSeq); err != nil {
		t.Fatal(err)
	}
	err := e.try(func(ctx context.Context, tx pgx.Tx) error {
		return events.Replay(ctx, tx, testOrg, keys.Projectors()...)
	})
	if err == nil {
		t.Fatal("replay accepted a tampered log")
	}
	for table, rows := range e.dumpProjections() {
		if len(rows) != 0 {
			t.Errorf("table %s not empty after failed replay rollback", table)
		}
	}
}

func TestS_53_1_SignerSelectOnly(t *testing.T) {
	e := newEnv(t)
	all := setupAll(t, e)
	ctx := e.ctxOnly()

	// Signer SELECT works on all five tables.
	for _, table := range []string{"gate_rp", "persons", "credentials", "nonce_uses", "sessions"} {
		var n int
		if err := e.signerPool.QueryRow(ctx, `SELECT count(*) FROM public.`+table).Scan(&n); err != nil {
			t.Errorf("mc_signer SELECT on %s: %v", table, err)
		}
	}
	inTx := func(pool interface {
		Begin(context.Context) (pgx.Tx, error)
	}, stmt string, args ...any) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, stmt, args...)
		return err
	}
	// Signer INSERT/UPDATE/DELETE are permission-denied on all five tables.
	signerWrites := []struct {
		table string
		stmt  string
	}{
		{"gate_rp", `INSERT INTO public.gate_rp (org_id, rp_id, origin, seq, at) VALUES ('x', 'gate.example.com', 'https://gate.example.com', 1, now())`},
		{"persons", `INSERT INTO public.persons (org_id, person_id, roles, added_seq, added_at) VALUES ('x', 'per_00000000000000000000000000000001', ARRAY['member'], 1, now())`},
		{"credentials", `INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('x', 'AQ', 'per_00000000000000000000000000000001', -7, '\x01', repeat('0', 32), false, 0, 0, 1, now())`},
		{"nonce_uses", `INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('x', 'AQ', 'n', 1, 'sign_in', '', now())`},
		{"sessions", `INSERT INTO public.sessions (org_id, session_id, person_id, credential_id, token_hash, created_at, expires_at, started_seq) VALUES ('x', 'ses_00000000000000000000000000000001', 'per_00000000000000000000000000000001', 'AQ', '\x01', now(), now() + interval '1 hour', 1)`},
		{"gate_rp", `UPDATE public.gate_rp SET origin = 'https://other.example.com'`},
		{"persons", `UPDATE public.persons SET roles = ARRAY['member']`},
		{"credentials", `UPDATE public.credentials SET sign_count = 1`},
		{"nonce_uses", `UPDATE public.nonce_uses SET purpose = 'release'`},
		{"sessions", `UPDATE public.sessions SET ended_seq = 1`},
		{"gate_rp", `DELETE FROM public.gate_rp`},
		{"persons", `DELETE FROM public.persons`},
		{"credentials", `DELETE FROM public.credentials`},
		{"nonce_uses", `DELETE FROM public.nonce_uses`},
		{"sessions", `DELETE FROM public.sessions`},
	}
	for _, tc := range signerWrites {
		err := inTx(e.signerPool, tc.stmt)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("mc_signer %s: err = %v, want permission denied", tc.table, err)
		}
	}
	// mc_app has no DELETE anywhere.
	for table := range map[string]bool{"gate_rp": true, "persons": true, "credentials": true, "nonce_uses": true, "sessions": true} {
		err := inTx(e.appPool, `DELETE FROM public.`+table)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("mc_app DELETE %s: err = %v, want permission denied", table, err)
		}
	}
	// PUBLIC has nothing.
	for _, table := range []string{"gate_rp", "persons", "credentials", "nonce_uses", "sessions"} {
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			var ok bool
			if err := e.adminPool.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1
					FROM pg_catalog.pg_class c,
					     LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
					WHERE c.oid = $1::regclass AND a.grantee = 0 AND a.privilege_type = $2
				)`, "public."+table, priv).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Errorf("PUBLIC has %s on %s", priv, table)
			}
		}
	}

	// Appending a key event as mc_signer is refused by the projector and
	// rolls back. The database insert trigger now refuses this first, so
	// disable the event triggers for this check to keep the projector's writer
	// guard covered.
	e.disableEventTriggers()
	beforeSeq := e.eventHeadSeq()
	ctxS, cancelS := e.ctx()
	defer cancelS()
	txS, err := e.signerPool.Begin(ctxS)
	if err != nil {
		t.Fatal(err)
	}
	_, err = keys.NewLog().Append(ctxS, txS, testOrg, events.Draft{
		Type:    facts.TypePersonAdded,
		Actor:   "init",
		Subject: pid(99),
		Payload: facts.PersonAdded{PersonID: pid(99), Roles: []string{facts.RoleMember}},
	})
	if err == nil {
		t.Fatal("projector accepted person.added written by mc_signer")
	}
	if !strings.Contains(err.Error(), "writer") {
		t.Errorf("wrong writer error = %v", err)
	}
	_ = txS.Rollback(context.Background())
	if _, err := e.adminPool.Exec(e.ctxOnly(), `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatalf("re-enable event triggers: %v", err)
	}
	if got := e.eventHeadSeq(); got != beforeSeq {
		t.Errorf("head seq after signer rejection = %d, want %d", got, beforeSeq)
	}
	if got := e.countEvents(facts.TypePersonAdded); got != 1 {
		t.Errorf("person.added events after signer rejection = %d, want 1", got)
	}
	_ = all

	// Dependency graph: keys and signer link no go-webauthn, CBOR or
	// webauthntest.
	root := "../.."
	for _, pkg := range []string{
		"github.com/bulkhead-labs/merge-checkers/internal/keys",
		"github.com/bulkhead-labs/merge-checkers/internal/signer",
	} {
		cmd := exec.Command("go", "list", "-deps", pkg)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
		}
		for _, dep := range strings.Fields(string(out)) {
			for _, forbidden := range []string{
				"github.com/go-webauthn/",
				"github.com/fxamacker/cbor",
				"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest",
			} {
				if strings.HasPrefix(dep, forbidden) {
					t.Errorf("%s depends on forbidden package %s", pkg, dep)
				}
			}
		}
	}
}
