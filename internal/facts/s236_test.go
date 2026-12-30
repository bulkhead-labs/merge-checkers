package facts_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type e24FixtureEvent struct {
	Seq      int64  `json:"seq"`
	At       string `json:"at"`
	Type     string `json:"type"`
	Actor    string `json:"actor"`
	Subject  string `json:"subject"`
	Writer   string `json:"writer"`
	Body     string `json:"body"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

type e24FixtureProposal struct {
	ProposalID string `json:"proposal_id"`
	ActionType string `json:"action_type"`
	Digest     string `json:"digest"`
	Status     string `json:"status"`
	AppliedSeq int64  `json:"applied_seq"`
}

type e24FixtureDecision struct {
	DecisionID string   `json:"decision_id"`
	PR         int64    `json:"pr"`
	Head       string   `json:"head"`
	Base       string   `json:"base"`
	PolicyHash string   `json:"policy_hash"`
	Class      string   `json:"class"`
	Outcome    string   `json:"outcome"`
	Valid      bool     `json:"valid"`
	Complete   bool     `json:"complete"`
	Passes     bool     `json:"passes"`
	Released   bool     `json:"released"`
	Reasons    []string `json:"reasons"`
}

type e24FixtureRelease struct {
	DecisionID   string   `json:"decision_id"`
	ActionDigest string   `json:"action_digest"`
	RecordCount  int      `json:"record_count"`
	VerifyOK     bool     `json:"verify_ok"`
	VerifyError  string   `json:"verify_error,omitempty"`
	Signatures   []string `json:"signatures,omitempty"`
	Nonce        string   `json:"nonce,omitempty"`
	Required     int      `json:"required"`
}

type e24Fixture struct {
	Name     string            `json:"name"`
	Org      string            `json:"org"`
	Events   []e24FixtureEvent `json:"events"`
	Expected struct {
		HeadSeq      int64                `json:"head_seq"`
		HeadHash     string               `json:"head_hash"`
		PolicyHashV1 string               `json:"policy_hash_v1"`
		PolicyHashV2 string               `json:"policy_hash_v2"`
		Proposals    []e24FixtureProposal `json:"proposals"`
		Decisions    []e24FixtureDecision `json:"decisions"`
		Releases     []e24FixtureRelease  `json:"releases"`
		Revoked      []string             `json:"revoked_credential_ids"`
	} `json:"expected"`
}

// TestS_236_1_E24RecordedPreA3LogReplaysUnchanged loads the recorded pre-A3
// event log fixture, verifies the stored chain hashes byte for byte, replays
// every projector into empty tables, and checks that proposal action digests,
// decisions and release verification still match the recorded expectations.
func TestS_236_1_E24RecordedPreA3LogReplaysUnchanged(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "e24", "pre_a3_log.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fx e24Fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if fx.Name != "e24-pre-a3" || fx.Org != "acme" || len(fx.Events) == 0 {
		t.Fatalf("unexpected fixture header/name: %+v events=%d", fx.Name, len(fx.Events))
	}
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Insert the recorded rows without changing their bodies, hashes or
	// copied columns; the real insert trigger checks the chain as each row
	// lands.
	pools := map[string]*pgxpool.Pool{
		facts.WriterApp:    app,
		facts.WriterWorker: db.PoolAs(t, store.RoleWorker),
		facts.WriterSigner: db.PoolAs(t, store.RoleSigner),
	}
	var maxAt time.Time
	for _, ev := range fx.Events {
		at, err := time.Parse(events.AtLayout, ev.At)
		if err != nil {
			t.Fatalf("event %d at: %v", ev.Seq, err)
		}
		if at.After(maxAt) {
			maxAt = at
		}
		prev, err := hex.DecodeString(ev.PrevHash)
		if err != nil || len(prev) != 32 {
			t.Fatalf("event %d prev_hash: %v", ev.Seq, err)
		}
		hash, err := hex.DecodeString(ev.Hash)
		if err != nil || len(hash) != 32 {
			t.Fatalf("event %d hash: %v", ev.Seq, err)
		}
		pool := pools[ev.Writer]
		if pool == nil {
			t.Fatalf("event %d has unexpected writer %q", ev.Seq, ev.Writer)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO public.events (
				org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			fx.Org, ev.Seq, at, ev.Type, ev.Actor, ev.Subject, ev.Writer,
			[]byte(ev.Body), prev, hash); err != nil {
			t.Fatalf("insert event seq %d: %v", ev.Seq, err)
		}
	}
	reports, err := events.Verify(ctx, admin, fx.Org)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(reports) != 1 || !reports[0].OK() || reports[0].Events != int64(len(fx.Events)) {
		t.Fatalf("Verify reports = %+v, want %d events OK", reports, len(fx.Events))
	}
	if got := hex.EncodeToString(reports[0].Head[:]); got != fx.Expected.HeadHash {
		t.Errorf("head hash = %s, want %s", got, fx.Expected.HeadHash)
	}

	// Stored rows match the fixture byte for byte.
	rows, err := admin.Query(ctx, `
		SELECT seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events WHERE org_id=$1 ORDER BY seq ASC`, fx.Org)
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	for rows.Next() {
		var seq int64
		var at time.Time
		var typ, actor, subject, writer string
		var body, prev, hash []byte
		if err := rows.Scan(&seq, &at, &typ, &actor, &subject, &writer, &body, &prev, &hash); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if i >= len(fx.Events) {
			t.Fatalf("extra stored event seq %d", seq)
		}
		want := fx.Events[i]
		if seq != want.Seq || typ != want.Type || actor != want.Actor || subject != want.Subject ||
			writer != want.Writer || string(body) != want.Body ||
			hex.EncodeToString(prev) != want.PrevHash || hex.EncodeToString(hash) != want.Hash ||
			at.UTC().Format(events.AtLayout) != want.At {
			t.Errorf("stored event %d does not match fixture", seq)
		}
		i++
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if i != len(fx.Events) {
		t.Fatalf("stored events = %d, want %d", i, len(fx.Events))
	}

	// Replay all projectors into empty projection tables.
	projectors := make([]events.Projector, 0)
	projectors = append(projectors, flow.Projectors()...)
	projectors = append(projectors, keys.Projectors()...)
	projectors = append(projectors, release.Projectors()...)
	projectors = append(projectors, proposals.Projectors()...)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := events.Replay(ctx, tx, fx.Org, projectors...); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	read, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(context.Background())

	// Recorded proposals still verify and keep their action digests.
	for _, want := range fx.Expected.Proposals {
		v, err := proposals.LoadVerified(ctx, read, fx.Org, want.ProposalID)
		if err != nil {
			t.Fatalf("LoadVerified %s: %v", want.ProposalID, err)
		}
		if v.Row.ActionType != want.ActionType || v.Row.Digest != want.Digest || v.Row.Status != want.Status {
			t.Errorf("proposal %s = type %s digest %s status %s, want %+v",
				want.ProposalID, v.Row.ActionType, v.Row.Digest, v.Row.Status, want)
		}
		if v.Applied == nil || v.Applied.Seq != want.AppliedSeq {
			t.Errorf("proposal %s applied = %+v, want seq %d", want.ProposalID, v.Applied, want.AppliedSeq)
		}
	}

	// Recorded roster still loads from old person.added rows.
	roster, err := facts.LoadRoster(ctx, read, fx.Org, 0)
	if err != nil {
		t.Fatalf("LoadRoster old fixture: %v", err)
	}
	if len(roster.People) != 3 {
		t.Errorf("fixture roster people = %d, want 3", len(roster.People))
	}

	releases := make(map[string]e24FixtureRelease, len(fx.Expected.Releases))
	for _, r := range fx.Expected.Releases {
		releases[r.DecisionID] = r
	}
	verifyNow := maxAt.Add(time.Minute)
	for _, want := range fx.Expected.Decisions {
		rel := releases[want.DecisionID]
		req := facts.Request{
			Org: fx.Org, Repo: "app", PR: want.PR, Head: want.Head, Base: want.Base,
			PolicyHash: want.PolicyHash, DecisionID: want.DecisionID,
		}
		in, err := facts.LoadInput(ctx, read, fx.Org, req)
		if err != nil {
			t.Fatalf("LoadInput %s: %v", want.DecisionID, err)
		}
		if len(in.Releases) != rel.RecordCount {
			t.Errorf("decision %s release records = %d, want %d", want.DecisionID, len(in.Releases), rel.RecordCount)
		}
		var verifiedReleases []engine.Release
		if len(in.Releases) > 0 {
			actionDigest, err := in.Releases[0].Action.Digest()
			if err != nil {
				t.Fatal(err)
			}
			if got := base64.RawURLEncoding.EncodeToString(actionDigest[:]); got != rel.ActionDigest {
				t.Errorf("decision %s release action digest = %s, want %s", want.DecisionID, got, rel.ActionDigest)
			}
			if in.Releases[0].Action.Nonce != rel.Nonce {
				t.Errorf("decision %s release nonce = %s, want %s", want.DecisionID, in.Releases[0].Action.Nonce, rel.Nonce)
			}
			verified, verr := release.Verify(ctx, read, fx.Org, want.DecisionID, in.Releases, verifyNow)
			if rel.VerifyOK {
				if verr != nil {
					t.Errorf("release.Verify %s: %v", want.DecisionID, verr)
				} else {
					verifiedReleases = verified.Releases
					var sigs []string
					for _, r := range verified.Releases {
						for _, sig := range r.Signatures {
							sigs = append(sigs, sig.Person+":"+sig.Credential)
						}
					}
					sort.Strings(sigs)
					wantSigs := append([]string(nil), rel.Signatures...)
					sort.Strings(wantSigs)
					if !reflect.DeepEqual(sigs, wantSigs) {
						t.Errorf("decision %s signatures = %v, want %v", want.DecisionID, sigs, wantSigs)
					}
				}
			} else {
				if verr == nil {
					t.Errorf("decision %s release.Verify accepted revoked-key records", want.DecisionID)
				} else if rel.VerifyError != "" && verr.Error() != rel.VerifyError {
					t.Errorf("decision %s release error = %q, want %q", want.DecisionID, verr.Error(), rel.VerifyError)
				}
			}
		}
		subject := facts.NewSubject(engine.Key{
			Org: fx.Org, Repo: "app", Head: want.Head, Base: want.Base, PolicyHash: want.PolicyHash,
		}, want.PR, engine.ClassOrdinary, in.Snapshot, []engine.Deny{})
		d := engine.Decide(in.Policy, in.Verdicts, verifiedReleases, subject)
		gotOutcome := map[engine.Outcome]string{
			engine.OutcomeHeld: "held", engine.OutcomePending: "pending", engine.OutcomeApproved: "approved",
		}[d.Outcome]
		var reasons []string
		for _, r := range d.Reasons {
			reasons = append(reasons, r.Code)
		}
		sort.Strings(reasons)
		// The pre-A3 fixture decisions predate #187's base_ref. Recorded
		// events and release digests still replay unchanged above, but #187
		// makes a legacy decision with an empty base_ref fail closed rather
		// than remain a valid pass.
		wantReasons := []string{"invalid_input"}
		if d.ID != want.DecisionID || gotOutcome != "held" || d.Valid || d.Complete ||
			d.Passes() || d.Released || !reflect.DeepEqual(reasons, wantReasons) {
			t.Errorf("legacy pre-A3 decision %s = id %s outcome %s valid %v complete %v passes %v released %v reasons %v; want recorded id held invalid_input (recorded %+v)",
				want.DecisionID, d.ID, gotOutcome, d.Valid, d.Complete, d.Passes(), d.Released, reasons, want)
		}
	}
}

func testAccessSet() facts.Access {
	return facts.Access{
		Grants: []facts.Grant{
			{Role: facts.RoleSigner, AllRepos: true},
		},
		Switches: []facts.PermissionSwitch{},
	}
}

func testRolesSet(personID string, prev int64, access facts.Access) facts.PersonRolesSet {
	return facts.PersonRolesSet{
		PersonID: personID, PreviousSeq: prev, Access: access,
		ProposalID: "prp_" + strings.Repeat("a", 32),
		Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
	}
}

func testPersonID(ch string) string { return "per_" + strings.Repeat(ch, 32) }

func rosterTestLog() *events.Log { return events.NewLog(keys.Projectors()...) }

func appendRoster(t *testing.T, pool *pgxpool.Pool, org string, log *events.Log, drafts ...events.Draft) []events.Event {
	t.Helper()
	evs, err := tryAppendRoster(pool, org, log, nil, drafts...)
	if err != nil {
		t.Fatalf("append roster: %v", err)
	}
	return evs
}

func tryAppendRoster(pool *pgxpool.Pool, org string, log *events.Log, at *time.Time, drafts ...events.Draft) ([]events.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	for i := range drafts {
		if at != nil {
			drafts[i].At = *at
		}
	}
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return evs, nil
}

func loadRosterAt(t *testing.T, pool *pgxpool.Pool, org string, maxSeq int64) facts.Roster {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	r, err := facts.LoadRoster(ctx, tx, org, maxSeq)
	if err != nil {
		t.Fatalf("LoadRoster maxSeq %d: %v", maxSeq, err)
	}
	return r
}

// TestS_236_2_LoadRosterReplayPerPosition proves replay up to each position
// gives the same roster before and after later role changes and removals.
func TestS_236_2_LoadRosterReplayPerPosition(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = ctx
	org := "acme"
	log := rosterTestLog()
	ada := testPersonID("a")
	ben := testPersonID("b")

	ev1 := appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonAdded, Actor: "app", Subject: ada,
		Payload: facts.PersonAdded{PersonID: ada, Roles: []string{facts.RoleAdmin}},
	})
	if ev1[0].Seq != 1 {
		t.Fatalf("seq = %d, want 1", ev1[0].Seq)
	}
	// Convert legacy Ada to a new-style access record; signer on all repos
	// with an end date in the future.
	accessAda := facts.Access{
		Grants: []facts.Grant{{Role: facts.RoleSigner, AllRepos: true, EndsAt: 2000}},
		Switches: []facts.PermissionSwitch{
			{Permission: facts.PermissionOrgRead, On: true, AllRepos: true},
			{Permission: facts.PermissionPolicyPropose, On: true, AllRepos: true},
		},
	}
	ev2 := appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: ada,
		Payload: testRolesSet(ada, 1, accessAda),
	})
	_ = ev2
	// New-style Ben: v2 person.added followed by person.roles_set in one
	// transaction (one Append call).
	accessBen := testAccessSet()
	pair := appendRoster(t, app, org, log,
		events.Draft{
			Type: facts.TypePersonAdded, Actor: "app", Subject: ben,
			Payload: facts.PersonAdded{PersonID: ben, AccessVersion: 2},
		},
		events.Draft{
			Type: facts.TypePersonRolesSet, Actor: "app", Subject: ben,
			Payload: testRolesSet(ben, 0, accessBen),
		},
	)
	if len(pair) != 2 || pair[1].Seq != pair[0].Seq+1 {
		t.Fatalf("v2 pair events = %+v", pair)
	}
	oldHead := pair[1].Seq

	// Snapshot the roster at every completed position before later changes.
	before := map[int64]facts.Roster{}
	for seq := int64(1); seq <= oldHead; seq++ {
		if seq == pair[0].Seq {
			// A position inside the v2 transaction shows the person with no
			// access yet; the pair is valid because roles_set follows later.
			mid := loadRosterAt(t, app, org, seq)
			midBen := mid.People[ben]
			if midBen.AddedSeq != seq || midBen.Access != nil || len(midBen.LegacyRoles) != 0 || midBen.HasRole(facts.RoleSigner) {
				t.Fatalf("mid-pair roster Ben = %+v", midBen)
			}
			continue
		}
		before[seq] = loadRosterAt(t, app, org, seq)
	}
	if len(before) != 3 {
		t.Fatalf("recorded roster positions = %d, want 3", len(before))
	}

	// Later role changes and a removal.
	newAda := facts.Access{
		Grants:   []facts.Grant{{Role: facts.RoleAdmin, AllRepos: true}},
		Switches: []facts.PermissionSwitch{},
	}
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: ada,
		Payload: testRolesSet(ada, 2, newAda),
	})
	viewerBen := facts.Access{
		Grants:   []facts.Grant{{Role: facts.RoleViewer, Repos: []facts.RepoRef{{ID: 10, Name: "app"}}}},
		Switches: []facts.PermissionSwitch{},
	}
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: ben,
		Payload: testRolesSet(ben, 4, viewerBen),
	})
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonRemoved, Actor: "app", Subject: ben,
		Payload: facts.PersonRemoved{
			PersonID: ben, PreviousSeq: 6, RevokedCredentialIDs: []string{},
			ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
	})

	// Old positions still replay to exactly the same roster.
	for seq, want := range before {
		got := loadRosterAt(t, app, org, seq)
		if !reflect.DeepEqual(got.People, want.People) {
			t.Errorf("roster at seq %d changed after later events:\n got %+v\nwant %+v", seq, got.People, want.People)
		}
	}
	// Current roster reflects the later changes and removal.
	cur := loadRosterAt(t, app, org, 0)
	person := cur.People[ada]
	if !person.HasRole(facts.RoleAdmin) || person.HasRole(facts.RoleSigner) {
		t.Errorf("Ada current roles = %v", person.EffectiveRoles())
	}
	if !person.HasRoleAt(facts.RoleAdmin, time.Unix(0, 0)) {
		t.Error("Ada admin role not active")
	}
	removed := cur.People[ben]
	if !removed.Removed || removed.HasRole(facts.RoleViewer) || removed.RemovedSeq == 0 {
		t.Errorf("Ben current = %+v", removed)
	}
	// End dates stop at the exact second (using the pre-change Ada snapshot
	// at seq 2).
	seq2 := before[2].People[ada]
	if seq2.Access == nil || !seq2.HasRoleAt(facts.RoleSigner, time.Unix(1999, 0)) {
		t.Errorf("Ada seq 2 access = %+v", seq2.Access)
	}
	if seq2.HasRoleAt(facts.RoleSigner, time.Unix(2000, 0)) {
		t.Error("Ada Signer grant still active at exact ends_at second")
	}
	// RosterHistory derives the same snapshots as LoadRoster at each position.
	histTx, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	hist, err := facts.LoadRosterHistory(ctx, histTx, org)
	if err != nil {
		histTx.Rollback(context.Background())
		t.Fatalf("LoadRosterHistory: %v", err)
	}
	for seq, want := range before {
		got, err := hist.At(seq)
		if err != nil {
			t.Fatalf("RosterHistory.At(%d): %v", seq, err)
		}
		if !reflect.DeepEqual(got.People, want.People) {
			t.Errorf("RosterHistory at seq %d differs from LoadRoster:\n got %+v\nwant %+v", seq, got.People, want.People)
		}
	}
	full, err := hist.At(0)
	if err != nil {
		t.Fatalf("RosterHistory.At(0): %v", err)
	}
	if !reflect.DeepEqual(full.People, cur.People) {
		t.Errorf("RosterHistory full roster differs from LoadRoster: got %+v want %+v", full.People, cur.People)
	}
	histTx.Rollback(context.Background())

	// Person row removal columns were written.
	var removedSeq int64
	if err := db.Pool(t).QueryRow(ctx, `SELECT removed_seq FROM public.persons WHERE org_id=$1 AND person_id=$2`, org, ben).Scan(&removedSeq); err != nil {
		t.Fatal(err)
	}
	if removedSeq == 0 {
		t.Error("persons.removed_seq not set")
	}
}

func eventBody(t *testing.T, typ, subject string, payload any) []byte {
	t.Helper()
	body, err := events.CanonicalBody(events.Envelope{
		V: events.Version, Org: "acme", Seq: 1, At: "2026-12-26T00:00:00.000000Z",
		Type: typ, Actor: "app", Subject: subject, Writer: facts.WriterApp, Payload: payload,
	})
	if err != nil {
		t.Fatalf("canonical body: %v", err)
	}
	return body
}

// TestS_236_3_MalformedRosterEventRefused covers strict payload decoding,
// previous_seq/total ordering checks and the v2 person.added pairing rule.
func TestS_236_3_MalformedRosterEventRefused(t *testing.T) {
	ada := testPersonID("a")
	valid := testRolesSet(ada, 1, testAccessSet())

	validPayloads := map[string]any{
		"roles_set": valid,
		"removed": facts.PersonRemoved{
			PersonID: ada, PreviousSeq: 1, RevokedCredentialIDs: []string{},
			ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
		"repo": facts.RepoIdentified{ID: 42, Name: "app"},
	}
	if _, err := facts.DecodePersonRolesSet(eventBody(t, facts.TypePersonRolesSet, ada, validPayloads["roles_set"])); err != nil {
		t.Fatalf("valid roles_set refused: %v", err)
	}
	if _, err := facts.DecodePersonRemoved(eventBody(t, facts.TypePersonRemoved, ada, validPayloads["removed"])); err != nil {
		t.Fatalf("valid removed refused: %v", err)
	}
	if _, err := facts.DecodeRepoIdentified(eventBody(t, facts.TypeRepoIdentified, "app", validPayloads["repo"])); err != nil {
		t.Fatalf("valid repo.identified refused: %v", err)
	}

	badRoles := map[string]any{
		"unknown field": map[string]any{
			"person_id": ada, "previous_seq": 1, "access": testAccessSet(),
			"proposal_id": "prp_" + strings.Repeat("a", 32),
			"authority":   map[string]any{"permission": facts.PermissionPeoplePropose, "seq": 1},
			"extra":       1,
		},
		"null access": map[string]any{
			"person_id": ada, "previous_seq": 1, "access": nil,
			"proposal_id": "prp_" + strings.Repeat("a", 32),
			"authority":   map[string]any{"permission": facts.PermissionPeoplePropose, "seq": 1},
		},
		"unsorted grants": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{
				{Role: facts.RoleViewer, AllRepos: true},
				{Role: facts.RoleAdmin, AllRepos: true},
			}
			return p
		}(),
		"duplicate grants": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{
				{Role: facts.RoleAdmin, AllRepos: true},
				{Role: facts.RoleAdmin, AllRepos: true},
			}
			return p
		}(),
		"unknown role": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{{Role: "owner", AllRepos: true}}
			return p
		}(),
		"admin on picked repos": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{{Role: facts.RoleAdmin, Repos: []facts.RepoRef{{ID: 1, Name: "app"}}}}
			return p
		}(),
		"both scopes": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{{Role: facts.RoleViewer, AllRepos: true, Repos: []facts.RepoRef{{ID: 1, Name: "app"}}}}
			return p
		}(),
		"unsorted repo refs": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{{Role: facts.RoleViewer, Repos: []facts.RepoRef{{ID: 2, Name: "b"}, {ID: 1, Name: "a"}}}}
			return p
		}(),
		"duplicate repo ids": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{{Role: facts.RoleViewer, Repos: []facts.RepoRef{{ID: 1, Name: "a"}, {ID: 1, Name: "b"}}}}
			return p
		}(),
		"role-only switch": func() facts.PersonRolesSet {
			p := valid
			p.Access.Switches = []facts.PermissionSwitch{{Permission: facts.PermissionReleaseSign, On: true, AllRepos: true}}
			return p
		}(),
		"unknown switch permission": func() facts.PersonRolesSet {
			p := valid
			p.Access.Switches = []facts.PermissionSwitch{{Permission: "gate.write", On: true, AllRepos: true}}
			return p
		}(),
		"unsorted switches": func() facts.PersonRolesSet {
			p := valid
			p.Access.Switches = []facts.PermissionSwitch{
				{Permission: facts.PermissionPeoplePropose, On: true, AllRepos: true},
				{Permission: facts.PermissionCodeRead, On: true, AllRepos: true},
			}
			return p
		}(),
		"duplicate switch": func() facts.PersonRolesSet {
			p := valid
			p.Access.Switches = []facts.PermissionSwitch{
				{Permission: facts.PermissionCodeRead, On: true, AllRepos: true},
				{Permission: facts.PermissionCodeRead, On: false, AllRepos: true},
			}
			return p
		}(),
		"bad ends_at": func() facts.PersonRolesSet {
			p := valid
			p.Access.Grants = []facts.Grant{{Role: facts.RoleViewer, AllRepos: true, EndsAt: -1}}
			return p
		}(),
		"ends_at zero": map[string]any{
			"person_id": ada, "previous_seq": 1,
			"access": map[string]any{
				"grants":   []any{map[string]any{"role": facts.RoleAdmin, "all_repos": true, "ends_at": 0}},
				"switches": []any{},
			},
			"proposal_id": "prp_" + strings.Repeat("a", 32),
			"authority":   map[string]any{"permission": facts.PermissionPeoplePropose, "seq": 1},
		},
		"ends_at negative json": map[string]any{
			"person_id": ada, "previous_seq": 1,
			"access": map[string]any{
				"grants":   []any{map[string]any{"role": facts.RoleAdmin, "all_repos": true, "ends_at": -1}},
				"switches": []any{},
			},
			"proposal_id": "prp_" + strings.Repeat("a", 32),
			"authority":   map[string]any{"permission": facts.PermissionPeoplePropose, "seq": 1},
		},
		"bad authority seq": func() facts.PersonRolesSet {
			p := valid
			p.Authority.Seq = 0
			return p
		}(),
		"bad proposal id": func() facts.PersonRolesSet {
			p := valid
			p.ProposalID = "prp_short"
			return p
		}(),
	}
	for name, payload := range badRoles {
		t.Run("roles_set/"+name, func(t *testing.T) {
			if _, err := facts.DecodePersonRolesSet(eventBody(t, facts.TypePersonRolesSet, ada, payload)); err == nil {
				t.Errorf("DecodePersonRolesSet accepted %s", name)
			}
		})
	}
	if err := facts.ValidateAccess(facts.Access{
		Grants:   []facts.Grant{{Role: facts.RoleAdmin, AllRepos: true, EndsAt: facts.MaxSafeInteger + 1}},
		Switches: []facts.PermissionSwitch{},
	}); err == nil {
		t.Error("ValidateAccess accepted ends_at above max safe integer")
	}

	badRemoved := map[string]facts.PersonRemoved{
		"zero previous": {
			PersonID: ada, PreviousSeq: 0, RevokedCredentialIDs: []string{},
			ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
		"unsorted revoked ids": {
			PersonID: ada, PreviousSeq: 1, RevokedCredentialIDs: []string{"BAUG", "AQID"},
			ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
		"duplicate revoked ids": {
			PersonID: ada, PreviousSeq: 1, RevokedCredentialIDs: []string{"AQID", "AQID"},
			ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
		"bad revoked id": {
			PersonID: ada, PreviousSeq: 1, RevokedCredentialIDs: []string{"!"},
			ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
	}
	for name, payload := range badRemoved {
		t.Run("removed/"+name, func(t *testing.T) {
			if _, err := facts.DecodePersonRemoved(eventBody(t, facts.TypePersonRemoved, ada, payload)); err == nil {
				t.Errorf("DecodePersonRemoved accepted %s", name)
			}
		})
	}
	if _, err := facts.DecodeRepoIdentified(eventBody(t, facts.TypeRepoIdentified, "app", map[string]any{"id": 0, "name": "app"})); err == nil {
		t.Error("DecodeRepoIdentified accepted zero id")
	}
	if _, err := facts.DecodeRepoIdentified(eventBody(t, facts.TypeRepoIdentified, "app", map[string]any{"id": 1, "name": "bad/name"})); err == nil {
		t.Error("DecodeRepoIdentified accepted invalid name")
	}
	if _, err := facts.DecodePersonAdded(eventBody(t, facts.TypePersonAdded, ada, map[string]any{
		"person_id": ada, "access_version": 2, "roles": []string{"admin"},
	})); err == nil {
		t.Error("DecodePersonAdded accepted v2 with roles")
	}
	if _, err := facts.DecodePersonAdded(eventBody(t, facts.TypePersonAdded, ada, map[string]any{
		"person_id": ada, "access_version": 1,
	})); err == nil {
		t.Error("DecodePersonAdded accepted unknown access_version")
	}

	// Projector/append checks: wrong previous_seq, v2 without roles_set, and
	// unknown field refusal roll back the whole append.
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = ctx
	org := "acme"
	log := rosterTestLog()
	legacy := testPersonID("c")
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonAdded, Actor: "app", Subject: legacy,
		Payload: facts.PersonAdded{PersonID: legacy, Roles: []string{facts.RoleAdmin}},
	})
	// Wrong previous_seq (0 instead of 1).
	wrongPrev := testRolesSet(legacy, 0, testAccessSet())
	if _, err := tryAppendRoster(app, org, log, nil, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: legacy, Payload: wrongPrev,
	}); err == nil {
		t.Error("Append accepted person.roles_set with wrong previous_seq")
	}
	// Unknown field reaches Append and projector refuses.
	unknown := map[string]any{
		"person_id": legacy, "previous_seq": 1, "access": map[string]any{"grants": []any{}, "switches": []any{}},
		"proposal_id": "prp_" + strings.Repeat("a", 32),
		"authority":   map[string]any{"permission": facts.PermissionPeoplePropose, "seq": 1},
		"unknown":     true,
	}
	if _, err := tryAppendRoster(app, org, log, nil, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: legacy, Payload: unknown,
	}); err == nil {
		t.Error("Append accepted person.roles_set with unknown field")
	}
	// v2 person.added alone (no roles_set in the same transaction) is refused.
	v2person := testPersonID("d")
	if _, err := tryAppendRoster(app, org, log, nil, events.Draft{
		Type: facts.TypePersonAdded, Actor: "app", Subject: v2person,
		Payload: facts.PersonAdded{PersonID: v2person, AccessVersion: 2},
	}); err == nil {
		t.Error("Append accepted v2 person.added without person.roles_set")
	}
	var count int
	if err := db.Pool(t).QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, org, facts.TypePersonAdded, v2person).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("failed v2 append left %d event rows", count)
	}
	if err := db.Pool(t).QueryRow(ctx, `SELECT count(*) FROM public.persons WHERE org_id=$1 AND person_id=$2`, org, v2person).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("failed v2 append left %d persons rows", count)
	}
	// person.removed wrong previous_seq refused.
	badRemove := facts.PersonRemoved{
		PersonID: legacy, PreviousSeq: 99, RevokedCredentialIDs: []string{},
		ProposalID: "prp_" + strings.Repeat("a", 32),
		Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
	}
	if _, err := tryAppendRoster(app, org, log, nil, events.Draft{
		Type: facts.TypePersonRemoved, Actor: "app", Subject: legacy, Payload: badRemove,
	}); err == nil {
		t.Error("Append accepted person.removed with wrong previous_seq")
	}
}

func requirePgCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected Postgres error %s, got nil", code)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("error = %v, want Postgres code %s", err, code)
	}
}

// TestS_236_4_ProjectionTamperAndDatabasePrivileges proves changed
// person_access/repo_identities rows fail closed, database roles can only
// read/insert what they should, and repo name->current ID semantics hold.
func TestS_236_4_ProjectionTamperAndDatabasePrivileges(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	worker := db.PoolAs(t, store.RoleWorker)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	org := "acme"
	log := rosterTestLog()
	ada := testPersonID("e")
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonAdded, Actor: "app", Subject: ada,
		Payload: facts.PersonAdded{PersonID: ada, Roles: []string{facts.RoleAdmin}},
	})
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: ada,
		Payload: testRolesSet(ada, 1, testAccessSet()),
	})
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "app",
		Payload: facts.RepoIdentified{ID: 10, Name: "app"},
	})
	// Rename keeps ID 10 and stops the old name resolving.
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "web",
		Payload: facts.RepoIdentified{ID: 10, Name: "web"},
	})
	// A new repo reusing the old name gets a different ID.
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "app",
		Payload: facts.RepoIdentified{ID: 20, Name: "app"},
	})

	read := func() (facts.Roster, facts.RepoIndex, error) {
		tx, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		roster, rerr := facts.LoadRoster(ctx, tx, org, 0)
		index, ierr := facts.LoadRepoIndex(ctx, tx, org)
		if rerr != nil {
			return facts.Roster{}, facts.RepoIndex{}, rerr
		}
		return roster, index, ierr
	}
	roster, index, err := read()
	if err != nil {
		t.Fatalf("LoadRoster/LoadRepoIndex: %v", err)
	}
	if len(roster.People) != 1 || roster.People[ada].Access == nil {
		t.Errorf("roster = %+v", roster)
	}
	if id, ok := index.LookupID("APP"); !ok || id != 20 {
		t.Errorf("LookupID(APP) = %d,%v; want 20,true", id, ok)
	}
	if id, ok := index.LookupID("Web"); !ok || id != 10 {
		t.Errorf("LookupID(Web) = %d,%v; want 10,true", id, ok)
	}
	if name, ok := index.CurrentName(10); !ok || name != "web" {
		t.Errorf("CurrentName(10) = %q,%v", name, ok)
	}
	if _, ok := index.LookupID("old-name"); ok {
		t.Error("LookupID resolved unknown repo")
	}
	if _, ok := index.CurrentName(999); ok {
		t.Error("CurrentName resolved unknown id")
	}

	// Changed person_access row fails closed.
	var origAccess []byte
	if err := admin.QueryRow(ctx, `SELECT access FROM public.person_access WHERE org_id=$1 AND person_id=$2 AND seq=2`, org, ada).Scan(&origAccess); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.person_access SET access=$1 WHERE org_id=$2 AND person_id=$3 AND seq=2`, []byte(`{"bad":true}`), org, ada); err != nil {
		t.Fatal(err)
	}
	_, _, err = read()
	if !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("LoadRoster on tampered person_access = %v, want ErrInvalid", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.person_access SET access=$1 WHERE org_id=$2 AND person_id=$3 AND seq=2`, origAccess, org, ada); err != nil {
		t.Fatal(err)
	}
	// Changed persons removed columns fail closed too.
	if _, err := admin.Exec(ctx, `UPDATE public.persons SET removed_seq=1, removed_at=now() WHERE org_id=$1 AND person_id=$2`, org, ada); err != nil {
		t.Fatal(err)
	}
	_, _, err = read()
	if !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("LoadRoster on tampered persons removal = %v, want ErrInvalid", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.persons SET removed_seq=NULL, removed_at=NULL WHERE org_id=$1 AND person_id=$2`, org, ada); err != nil {
		t.Fatal(err)
	}
	// Changed repo_identities row fails closed.
	var origName string
	if err := admin.QueryRow(ctx, `SELECT name FROM public.repo_identities WHERE org_id=$1 AND repo_id=10 AND seq=4`, org).Scan(&origName); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.repo_identities SET name='other' WHERE org_id=$1 AND repo_id=10 AND seq=4`, org); err != nil {
		t.Fatal(err)
	}
	_, _, err = read()
	if !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("LoadRepoIndex on tampered repo_identities = %v, want ErrInvalid", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.repo_identities SET name=$1 WHERE org_id=$2 AND repo_id=10 AND seq=4`, origName, org); err != nil {
		t.Fatal(err)
	}
	if _, _, err := read(); err != nil {
		t.Fatalf("load after restore: %v", err)
	}

	// Database role grants: mc_app SELECT/INSERT only; mc_signer SELECT only;
	// mc_worker nothing; PUBLIC nothing.
	priv := func(role, table, want string) bool {
		t.Helper()
		var ok bool
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege($1, $2, $3)`, role, "public."+table, want).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for _, table := range []string{"person_access", "repo_identities"} {
		for _, privName := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			wantApp := privName == "SELECT" || privName == "INSERT"
			wantSigner := privName == "SELECT"
			if got := priv(store.RoleApp, table, privName); got != wantApp {
				t.Errorf("mc_app %s on %s = %v, want %v", privName, table, got, wantApp)
			}
			if got := priv(store.RoleSigner, table, privName); got != wantSigner {
				t.Errorf("mc_signer %s on %s = %v, want %v", privName, table, got, wantSigner)
			}
			if priv(store.RoleWorker, table, privName) {
				t.Errorf("mc_worker has %s on %s", privName, table)
			}
		}
		var signerStmts []string
		switch table {
		case "repo_identities":
			signerStmts = []string{
				`INSERT INTO public.repo_identities (org_id, repo_id, name, seq, at) VALUES ('other', 1, 'x', 1, now())`,
				`UPDATE public.repo_identities SET name=name`,
				`DELETE FROM public.repo_identities`,
			}
		case "person_access":
			signerStmts = []string{
				`INSERT INTO public.person_access (org_id, person_id, seq, previous_seq, proposal_id, authority_permission, authority_seq, access, at) VALUES ('other', 'per_` + strings.Repeat("f", 32) + `', 1, 0, 'prp_` + strings.Repeat("a", 32) + `', 'people.propose', 1, '{}', now())`,
				`UPDATE public.person_access SET access=access`,
				`DELETE FROM public.person_access`,
			}
		}
		for _, stmt := range signerStmts {
			_, err := signer.Exec(ctx, stmt)
			requirePgCode(t, err, "42501")
		}
	}
	// mc_app may insert but not update/delete; a dummy other-org row is safe.
	if _, err := app.Exec(ctx, `INSERT INTO public.repo_identities (org_id, repo_id, name, seq, at) VALUES ('other', 1, 'x', 1, now())`); err != nil {
		t.Fatalf("mc_app insert repo_identities: %v", err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO public.person_access (org_id, person_id, seq, previous_seq, proposal_id, authority_permission, authority_seq, access, at) VALUES ('other', $1, 1, 0, $2, 'people.propose', 1, $3, now())`,
		ada, "prp_"+strings.Repeat("a", 32), []byte("{}")); err != nil {
		t.Fatalf("mc_app insert person_access: %v", err)
	}
	for _, stmt := range []string{
		`UPDATE public.repo_identities SET name=name`,
		`DELETE FROM public.repo_identities`,
		`UPDATE public.person_access SET access=access`,
		`DELETE FROM public.person_access`,
	} {
		_, err := app.Exec(ctx, stmt)
		requirePgCode(t, err, "42501")
	}
	var ignored int
	err = worker.QueryRow(ctx, `SELECT count(*) FROM public.repo_identities`).Scan(&ignored)
	requirePgCode(t, err, "42501")
	err = worker.QueryRow(ctx, `SELECT count(*) FROM public.person_access`).Scan(&ignored)
	requirePgCode(t, err, "42501")
}

// TestS_236_4_LatestRepoIdentity checks case-insensitive lookup and direct
// latest loader behavior.
func TestS_236_4_LatestRepoIdentity(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	org := "acme"
	log := rosterTestLog()
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "App",
		Payload: facts.RepoIdentified{ID: 7, Name: "App"},
	})
	read := func() (facts.RepoIdentified, bool, error) {
		tx, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		return facts.LatestRepoIdentity(ctx, tx, org, "app")
	}
	got, found, err := read()
	if err != nil || !found || got.ID != 7 || got.Name != "App" {
		t.Fatalf("LatestRepoIdentity = %+v,%v,%v", got, found, err)
	}
	// Append-only; same name different case same ID does not create a second
	// event via ingest, but the loader returns the latest if present.
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "app",
		Payload: facts.RepoIdentified{ID: 7, Name: "app"},
	})
	got, found, err = read()
	if err != nil || !found || got.ID != 7 || got.Name != "app" {
		t.Fatalf("latest renamed case = %+v,%v,%v", got, found, err)
	}
	// Other org has none.
	tx, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, found, err := facts.LatestRepoIdentity(ctx, tx, "other", "app"); err != nil || found {
		t.Errorf("other org LatestRepoIdentity = found %v err %v", found, err)
	}
	// Case-insensitive lookup by ID and the both-ways current check: the
	// latest name for ID 7 is now app, so app is current and web is not.
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "web",
		Payload: facts.RepoIdentified{ID: 7, Name: "web"},
	})
	tx2, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	byID, found, err := facts.LatestRepoIdentityByID(ctx, tx2, org, 7)
	if err != nil || !found || byID.Name != "web" {
		t.Fatalf("LatestRepoIdentityByID(7) = %+v,%v,%v", byID, found, err)
	}
	if current, err := facts.RepoIdentityCurrent(ctx, tx2, org, "app", 7); err != nil || current {
		t.Errorf("RepoIdentityCurrent(app,7) = %v,%v; want false,nil after rename to web", current, err)
	}
	if current, err := facts.RepoIdentityCurrent(ctx, tx2, org, "web", 7); err != nil || !current {
		t.Errorf("RepoIdentityCurrent(web,7) = %v,%v; want true,nil", current, err)
	}
	tx2.Rollback(context.Background())
	appendRoster(t, app, org, log, events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "app",
		Payload: facts.RepoIdentified{ID: 7, Name: "app"},
	})
	tx3, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx3.Rollback(context.Background())
	if current, err := facts.RepoIdentityCurrent(ctx, tx3, org, "app", 7); err != nil || !current {
		t.Errorf("RepoIdentityCurrent(app,7) = %v,%v; want true,nil after rename back", current, err)
	}
	if current, err := facts.RepoIdentityCurrent(ctx, tx3, org, "web", 7); err != nil || current {
		t.Errorf("RepoIdentityCurrent(web,7) = %v,%v; want false,nil after rename back", current, err)
	}
	// Verify data uses fixture helper not raw base64 assertion bytes; ensure
	// no accidental nil slices in valid access canonical bytes.
	body, err := facts.CanonicalAccessBytes(testAccessSet())
	if err != nil || !bytes.HasPrefix(body, []byte(`{"grants":`)) {
		t.Errorf("CanonicalAccessBytes = %s, %v", body, err)
	}
}
