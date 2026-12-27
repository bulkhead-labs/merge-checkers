package store_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// S-235-1..5: sqlc query tenant scoping. Every fixture puts the same primary
// key identifiers in two orgs with different values so a missing org_id
// predicate returns the wrong org's row instead of passing by accident.

var s235Base = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func s235Exec(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("exec %q: %v", strings.Join(strings.Fields(sql), " "), err)
	}
}

func s235Append(t *testing.T, ctx context.Context, app *pgxpool.Pool, org string, at time.Time, payloads ...map[string]any) []events.Event {
	t.Helper()
	log := events.NewLog()
	log.Clock = func() time.Time { return at }
	drafts := make([]events.Draft, 0, len(payloads))
	for i, p := range payloads {
		subject := "shared"
		if s, ok := p["subject"].(string); ok {
			subject = s
		}
		typ := "fixture.added"
		if ty, ok := p["type"].(string); ok {
			typ = ty
		}
		delete(p, "subject")
		delete(p, "type")
		drafts = append(drafts, events.Draft{Type: typ, Actor: "tester", Subject: subject, Payload: p})
		_ = i
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	out, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit append %s: %v", org, err)
	}
	return out
}

func s235Pool(t *testing.T) (context.Context, *pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx, db.Pool(t), db.PoolAs(t, store.RoleApp)
}

func TestS_235_1_StoreEventsAndTokensOrgScoped(t *testing.T) {
	ctx, admin, app := s235Pool(t)
	q := queries.New(app)

	// Same-event-type/subject fixtures in both orgs with distinct payloads.
	acmeEvents := s235Append(t, ctx, app, "acme", s235Base.Add(-2*time.Hour),
		map[string]any{"i": 1, "marker": "acme-1", "subject": "Shared"},
		map[string]any{"i": 2, "marker": "acme-2", "subject": "only-acme"},
	)
	betaEvents := s235Append(t, ctx, app, "beta", s235Base,
		map[string]any{"i": 1, "marker": "beta-1", "subject": "Shared"},
		map[string]any{"i": 2, "marker": "beta-2", "subject": "only-beta"},
		map[string]any{"i": 3, "marker": "beta-3", "subject": "Shared"},
	)
	if len(acmeEvents) != 2 || len(betaEvents) != 3 {
		t.Fatalf("appended acme=%d beta=%d, want 2/3", len(acmeEvents), len(betaEvents))
	}
	var zero [32]byte
	for _, ev := range append(append([]events.Event{}, acmeEvents...), betaEvents...) {
		if ev.Org == "" || (ev.Seq == 1 && ev.PrevHash != zero) {
			t.Fatalf("chain root for %s = %+v", ev.Org, ev)
		}
	}

	headA, err := q.GetHead(ctx, "acme")
	if err != nil || headA.OrgID != "acme" || headA.Seq != 2 {
		t.Fatalf("acme head = %+v err=%v", headA, err)
	}
	headB, err := q.GetHead(ctx, "beta")
	if err != nil || headB.OrgID != "beta" || headB.Seq != 3 {
		t.Fatalf("beta head = %+v err=%v", headB, err)
	}
	if bytes.Equal(headA.Hash, headB.Hash) {
		t.Error("acme and beta heads share a hash")
	}

	// GetEvent/EventsPage return only the asked org's rows for the same seq.
	evA, err := q.GetEvent(ctx, queries.GetEventParams{OrgID: "acme", Seq: 1})
	if err != nil || evA.OrgID != "acme" || !strings.Contains(string(evA.Body), "acme-1") {
		t.Fatalf("acme event 1 = %s err=%v", evA.Body, err)
	}
	evB, err := q.GetEvent(ctx, queries.GetEventParams{OrgID: "beta", Seq: 1})
	if err != nil || evB.OrgID != "beta" || !strings.Contains(string(evB.Body), "beta-1") {
		t.Fatalf("beta event 1 = %s err=%v", evB.Body, err)
	}
	if _, err := q.GetEvent(ctx, queries.GetEventParams{OrgID: "acme", Seq: 3}); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("acme event 3 error = %v, want ErrNoRows", err)
	}
	for _, tc := range []struct {
		org  string
		want int
	}{{"acme", 2}, {"beta", 3}} {
		rows, err := q.EventsPage(ctx, queries.EventsPageParams{OrgID: tc.org, Seq: 0, Limit: 100})
		if err != nil {
			t.Fatalf("EventsPage %s: %v", tc.org, err)
		}
		if len(rows) != tc.want {
			t.Fatalf("EventsPage %s = %d, want %d", tc.org, len(rows), tc.want)
		}
		for i, row := range rows {
			if row.OrgID != tc.org || row.Seq != int64(i+1) ||
				!strings.Contains(string(row.Body), tc.org+"-") {
				t.Errorf("EventsPage %s row %d = org=%s seq=%d body=%s", tc.org, i, row.OrgID, row.Seq, row.Body)
			}
			if strings.Contains(string(row.Body), (map[string]string{"acme": "beta-", "beta": "acme-"})[tc.org]) {
				t.Errorf("EventsPage %s row leaked other org marker: %s", tc.org, row.Body)
			}
		}
	}

	latestA, err := q.LatestEventByType(ctx, queries.LatestEventByTypeParams{OrgID: "acme", Type: "fixture.added"})
	if err != nil || latestA.OrgID != "acme" || latestA.Seq != 2 || !strings.Contains(string(latestA.Body), "acme-2") {
		t.Errorf("LatestEventByType acme = %+v err=%v", latestA, err)
	}
	latestB, err := q.LatestEventByType(ctx, queries.LatestEventByTypeParams{OrgID: "beta", Type: "fixture.added"})
	if err != nil || latestB.OrgID != "beta" || latestB.Seq != 3 || !strings.Contains(string(latestB.Body), "beta-3") {
		t.Errorf("LatestEventByType beta = %+v err=%v", latestB, err)
	}

	latestSubjA, err := q.LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{OrgID: "acme", Type: "fixture.added", Subject: "Shared"})
	if err != nil || latestSubjA.OrgID != "acme" || latestSubjA.Seq != 1 || !strings.Contains(string(latestSubjA.Body), "acme-1") {
		t.Errorf("LatestEventByTypeSubject acme = %+v err=%v", latestSubjA, err)
	}
	latestSubjB, err := q.LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{OrgID: "beta", Type: "fixture.added", Subject: "Shared"})
	if err != nil || latestSubjB.OrgID != "beta" || latestSubjB.Seq != 3 || !strings.Contains(string(latestSubjB.Body), "beta-3") {
		t.Errorf("LatestEventByTypeSubject beta = %+v err=%v", latestSubjB, err)
	}
	fold, err := q.LatestEventByTypeSubjectFold(ctx, queries.LatestEventByTypeSubjectFoldParams{OrgID: "beta", Type: "fixture.added", Lower: "shared"})
	if err != nil || fold.OrgID != "beta" || fold.Seq != 3 {
		t.Errorf("LatestEventByTypeSubjectFold beta = %+v err=%v", fold, err)
	}
	allSubjA, err := q.EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{OrgID: "acme", Type: "fixture.added", Subject: "Shared"})
	if err != nil || len(allSubjA) != 1 || !strings.Contains(string(allSubjA[0].Body), "acme-1") {
		t.Errorf("EventsByTypeSubject acme = %+v err=%v", allSubjA, err)
	}
	allSubjB, err := q.EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{OrgID: "beta", Type: "fixture.added", Subject: "Shared"})
	if err != nil || len(allSubjB) != 2 || !strings.Contains(string(allSubjB[0].Body), "beta-1") || !strings.Contains(string(allSubjB[1].Body), "beta-3") {
		t.Errorf("EventsByTypeSubject beta = %+v err=%v", allSubjB, err)
	}
	subjListA, err := q.ListEventSubjectsByType(ctx, queries.ListEventSubjectsByTypeParams{OrgID: "acme", Type: "fixture.added"})
	if err != nil || strings.Join(subjListA, ",") != "Shared,only-acme" {
		t.Errorf("ListEventSubjectsByType acme = %v err=%v", subjListA, err)
	}
	subjListB, err := q.ListEventSubjectsByType(ctx, queries.ListEventSubjectsByTypeParams{OrgID: "beta", Type: "fixture.added"})
	if err != nil || strings.Join(subjListB, ",") != "Shared,only-beta" {
		t.Errorf("ListEventSubjectsByType beta = %v err=%v", subjListB, err)
	}

	// ListOrgs is discovery across orgs by design; verify it sees both.
	orgs, err := q.ListOrgs(ctx)
	if err != nil || len(orgs) != 2 || orgs[0] != "acme" || orgs[1] != "beta" {
		t.Errorf("ListOrgs = %v err=%v", orgs, err)
	}

	// The insert trigger binds body.org to org_id: a forged acme row carrying
	// beta's canonical body is refused before it enters the chain.
	body, err := events.CanonicalBody(events.Envelope{
		V: events.Version, Org: "beta", Seq: 3, At: s235Base.Format(events.AtLayout),
		Type: "fixture.added", Actor: "tester", Subject: "s", Writer: "mc_app",
		Payload: map[string]any{"i": 99},
	})
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	var prev [32]byte
	copy(prev[:], acmeEvents[1].Hash[:])
	hash := events.Hash(prev, body)
	if _, err := app.Exec(ctx, `
		INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
		VALUES ('acme', 3, $1, 'fixture.added', 'tester', 's', 'mc_app', $2, $3, $4)`,
		s235Base, body, prev[:], hash[:]); err == nil || !strings.Contains(err.Error(), "columns do not match body") {
		t.Errorf("cross-org event body insert error = %v, want trigger org/body mismatch refusal", err)
	}

	// API tokens: same token_id in both orgs, different hashes/owners/scopes.
	hashA := bytes.Repeat([]byte{0x11}, 32)
	hashB := bytes.Repeat([]byte{0x22}, 32)
	for _, tc := range []struct {
		org, owner, scope string
		hash              []byte
	}{{"acme", "alice-acme", "read", hashA}, {"beta", "bob-beta", "propose", hashB}} {
		s235Exec(t, ctx, admin, `
			INSERT INTO public.api_tokens (org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at)
			VALUES ($1, 'tok_shared', $2, $3, $4, $5, $6, NULL)`,
			tc.org, tc.hash, tc.scope, tc.owner, s235Base, s235Base.Add(time.Hour))
	}
	tokA, err := q.GetAPIToken(ctx, queries.GetAPITokenParams{OrgID: "acme", TokenID: "tok_shared"})
	if err != nil || tokA.OrgID != "acme" || tokA.Owner != "alice-acme" || tokA.Scope != "read" {
		t.Errorf("GetAPIToken acme = %+v err=%v", tokA, err)
	}
	tokB, err := q.GetAPIToken(ctx, queries.GetAPITokenParams{OrgID: "beta", TokenID: "tok_shared"})
	if err != nil || tokB.OrgID != "beta" || tokB.Owner != "bob-beta" || tokB.Scope != "propose" {
		t.Errorf("GetAPIToken beta = %+v err=%v", tokB, err)
	}
	if _, err := q.GetAPITokenByOrgAndHash(ctx, queries.GetAPITokenByOrgAndHashParams{OrgID: "acme", Hash: hashB}); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("GetAPITokenByOrgAndHash wrong org error = %v, want ErrNoRows", err)
	}
	byHashB, err := q.GetAPITokenByHash(ctx, hashB)
	if err != nil || byHashB.OrgID != "beta" || byHashB.Owner != "bob-beta" {
		t.Errorf("GetAPITokenByHash beta = %+v err=%v", byHashB, err)
	}
	listA, err := q.ListAPITokens(ctx, "acme")
	if err != nil || len(listA) != 1 || listA[0].Owner != "alice-acme" {
		t.Errorf("ListAPITokens acme = %+v err=%v", listA, err)
	}
	listB, err := q.ListAPITokens(ctx, "beta")
	if err != nil || len(listB) != 1 || listB[0].Owner != "bob-beta" {
		t.Errorf("ListAPITokens beta = %+v err=%v", listB, err)
	}
	n, err := q.RevokeAPIToken(ctx, queries.RevokeAPITokenParams{
		OrgID: "acme", TokenID: "tok_shared",
		RevokedAt: pgtype.Timestamptz{Time: s235Base, Valid: true},
	})
	if err != nil || n != 1 {
		t.Fatalf("RevokeAPIToken acme = %d err=%v", n, err)
	}
	tokB, err = q.GetAPIToken(ctx, queries.GetAPITokenParams{OrgID: "beta", TokenID: "tok_shared"})
	if err != nil || tokB.RevokedAt.Valid {
		t.Errorf("beta token revoked by acme revoke: %+v err=%v", tokB, err)
	}
	// Token hashes are globally unique because authentication looks them up
	// without an org first.
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.api_tokens (org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at)
		VALUES ('beta', 'tok_dup', $1, 'read', 'dup', $2, $3, NULL)`,
		hashA, s235Base, s235Base.Add(time.Hour)); err == nil {
		t.Error("duplicate token hash across orgs succeeded, want unique violation")
	}
}

func TestS_235_2_StoreKeysAndEnrollOrgScoped(t *testing.T) {
	ctx, admin, app := s235Pool(t)
	q := queries.New(app)
	at := s235Base

	// gate_rp: GetGateRP is org scoped; ListGateRPOrgs is discovery only.
	for _, tc := range []struct{ org, rp, origin string }{
		{"acme", "gate.acme.example", "https://gate.acme.example"},
		{"beta", "gate.beta.example", "https://gate.beta.example"},
	} {
		if err := q.InsertGateRP(ctx, queries.InsertGateRPParams{OrgID: tc.org, RpID: tc.rp, Origin: tc.origin, Seq: 1, At: at}); err != nil {
			t.Fatalf("InsertGateRP %s: %v", tc.org, err)
		}
	}
	rpA, err := q.GetGateRP(ctx, "acme")
	if err != nil || rpA.OrgID != "acme" || rpA.RpID != "gate.acme.example" {
		t.Errorf("GetGateRP acme = %+v err=%v", rpA, err)
	}
	rpB, err := q.GetGateRP(ctx, "beta")
	if err != nil || rpB.OrgID != "beta" || rpB.RpID != "gate.beta.example" {
		t.Errorf("GetGateRP beta = %+v err=%v", rpB, err)
	}
	rpOrgs, err := q.ListGateRPOrgs(ctx)
	if err != nil || strings.Join(rpOrgs, ",") != "acme,beta" {
		t.Errorf("ListGateRPOrgs = %v err=%v", rpOrgs, err)
	}

	// persons: same person_id/github_id/login in both orgs, different roles
	// and an unlinked extra person for LinkPersonGitHub scoping.
	sharedPerson := "per_" + strings.Repeat("1", 32)
	unlinked := "per_" + strings.Repeat("2", 32)
	for _, tc := range []struct {
		org, role string
		ghID      int64
	}{{"acme", "admin", 42}, {"beta", "member", 42}} {
		if err := q.InsertPerson(ctx, queries.InsertPersonParams{OrgID: tc.org, PersonID: sharedPerson, Roles: []string{tc.role}, AddedSeq: 1, AddedAt: at}); err != nil {
			t.Fatalf("InsertPerson %s: %v", tc.org, err)
		}
		if err := q.InsertPerson(ctx, queries.InsertPersonParams{OrgID: tc.org, PersonID: unlinked, Roles: []string{tc.role}, AddedSeq: 2, AddedAt: at}); err != nil {
			t.Fatalf("InsertPerson unlinked %s: %v", tc.org, err)
		}
		s235Exec(t, ctx, admin, `
			UPDATE public.persons
			SET github_login='shared', github_id=$3, linked_seq=2, linked_at=$4
			WHERE org_id=$1 AND person_id=$2`, tc.org, sharedPerson, tc.ghID, at)
	}
	for _, tc := range []struct{ org, role string }{{"acme", "admin"}, {"beta", "member"}} {
		p, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: tc.org, PersonID: sharedPerson})
		if err != nil || p.OrgID != tc.org || len(p.Roles) != 1 || p.Roles[0] != tc.role {
			t.Errorf("GetPerson %s = %+v err=%v", tc.org, p, err)
		}
		byID, err := q.GetPersonByGitHubID(ctx, queries.GetPersonByGitHubIDParams{OrgID: tc.org, GithubID: pgtype.Int8{Int64: 42, Valid: true}})
		if err != nil || byID.OrgID != tc.org || len(byID.Roles) != 1 || byID.Roles[0] != tc.role {
			t.Errorf("GetPersonByGitHubID %s = %+v err=%v", tc.org, byID, err)
		}
		byLogin, err := q.GetPersonByGitHubLogin(ctx, queries.GetPersonByGitHubLoginParams{OrgID: tc.org, Column2: "SHARED"})
		if err != nil || byLogin.OrgID != tc.org || len(byLogin.Roles) != 1 || byLogin.Roles[0] != tc.role {
			t.Errorf("GetPersonByGitHubLogin %s = %+v err=%v", tc.org, byLogin, err)
		}
	}
	n, err := q.LinkPersonGitHub(ctx, queries.LinkPersonGitHubParams{
		OrgID: "acme", PersonID: unlinked,
		GithubLogin: pgtype.Text{String: "acme-unlinked", Valid: true},
		GithubID:    pgtype.Int8{Int64: 7, Valid: true},
		LinkedSeq:   pgtype.Int8{Int64: 2, Valid: true},
		LinkedAt:    pgtype.Timestamptz{Time: at, Valid: true},
	})
	if err != nil || n != 1 {
		t.Fatalf("LinkPersonGitHub acme = %d err=%v", n, err)
	}
	betaUnlinked, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: "beta", PersonID: unlinked})
	if err != nil || betaUnlinked.GithubLogin.Valid {
		t.Errorf("LinkPersonGitHub acme affected beta: %+v err=%v", betaUnlinked, err)
	}
	for org, wantPersons := range map[string]int64{"acme": 2, "beta": 2} {
		cnt, err := q.CountPersonsForOrg(ctx, org)
		if err != nil || cnt != wantPersons {
			t.Errorf("CountPersonsForOrg %s = %d err=%v", org, cnt, err)
		}
		people, err := q.ListPersonsByOrg(ctx, org)
		if err != nil || len(people) != 2 {
			t.Errorf("ListPersonsByOrg %s = %+v err=%v", org, people, err)
			continue
		}
		for _, p := range people {
			if p.OrgID != org {
				t.Errorf("ListPersonsByOrg %s returned org %s", org, p.OrgID)
			}
		}
		// ListPersonsForOrg reads the roles used to authorize enrollment
		// invites; it must see only the asked org's rows.
		forOrg, err := q.ListPersonsForOrg(ctx, org)
		if err != nil || len(forOrg) != 2 {
			t.Errorf("ListPersonsForOrg %s = %+v err=%v, want 2 rows", org, forOrg, err)
			continue
		}
		for _, p := range forOrg {
			if p.OrgID != org {
				t.Errorf("ListPersonsForOrg %s returned org %s", org, p.OrgID)
			}
			if org == "acme" && strings.Join(p.Roles, ",") != "admin" {
				t.Errorf("ListPersonsForOrg acme roles = %v, want admin", p.Roles)
			}
			if org == "beta" && strings.Join(p.Roles, ",") != "member" {
				t.Errorf("ListPersonsForOrg beta roles = %v, want member", p.Roles)
			}
		}
	}

	// credentials: same credential_id in both orgs with different key data and
	// a beta-only second credential for the shared person id.
	sharedCred := "AQID"
	betaExtraCred := "BAUG"
	for _, tc := range []struct {
		org, aaguid string
		usable      int64
		key         []byte
	}{
		{"acme", strings.Repeat("a", 32), 100, []byte("acme-key")},
		{"beta", strings.Repeat("b", 32), 200, []byte("beta-key")},
	} {
		if err := q.InsertCredential(ctx, queries.InsertCredentialParams{
			OrgID: tc.org, CredentialID: sharedCred, PersonID: sharedPerson, Alg: -7,
			PublicKey: tc.key, Aaguid: tc.aaguid, BackupEligible: false,
			UsableAfter: tc.usable, EnrolledSeq: 1, EnrolledAt: at,
		}); err != nil {
			t.Fatalf("InsertCredential %s: %v", tc.org, err)
		}
	}
	if err := q.InsertCredential(ctx, queries.InsertCredentialParams{
		OrgID: "beta", CredentialID: betaExtraCred, PersonID: sharedPerson, Alg: -7,
		PublicKey: []byte("beta-extra"), Aaguid: strings.Repeat("c", 32), BackupEligible: false,
		UsableAfter: 300, EnrolledSeq: 1, EnrolledAt: at,
	}); err != nil {
		t.Fatalf("InsertCredential beta extra: %v", err)
	}
	credA, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: "acme", CredentialID: sharedCred})
	if err != nil || credA.OrgID != "acme" || credA.UsableAfter != 100 || string(credA.PublicKey) != "acme-key" {
		t.Errorf("GetCredential acme = %+v err=%v", credA, err)
	}
	credB, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: "beta", CredentialID: sharedCred})
	if err != nil || credB.OrgID != "beta" || credB.UsableAfter != 200 || string(credB.PublicKey) != "beta-key" {
		t.Errorf("GetCredential beta = %+v err=%v", credB, err)
	}
	if _, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: "acme", CredentialID: betaExtraCred}); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("GetCredential acme for beta-only credential = %v, want ErrNoRows", err)
	}
	// Sign-in discovery intentionally sees every org owning a credential id;
	// sign-in then refuses ambiguity when more than one org is returned.
	credOrgs, err := q.ListCredentialOrgs(ctx, sharedCred)
	if err != nil || strings.Join(credOrgs, ",") != "acme,beta" {
		t.Errorf("ListCredentialOrgs = %v err=%v", credOrgs, err)
	}
	activeA, err := q.ListActiveCredentialsForPerson(ctx, queries.ListActiveCredentialsForPersonParams{OrgID: "acme", PersonID: sharedPerson})
	if err != nil || strings.Join(activeA, ",") != sharedCred {
		t.Errorf("ListActiveCredentialsForPerson acme = %v err=%v", activeA, err)
	}
	activeB, err := q.ListActiveCredentialsForPerson(ctx, queries.ListActiveCredentialsForPersonParams{OrgID: "beta", PersonID: sharedPerson})
	if err != nil || len(activeB) != 2 || strings.Join(activeB, ",") != sharedCred+","+betaExtraCred {
		t.Errorf("ListActiveCredentialsForPerson beta = %v err=%v", activeB, err)
	}
	if n, err := q.UpdateCredentialSignCount(ctx, queries.UpdateCredentialSignCountParams{
		OrgID: "acme", CredentialID: sharedCred, SignCount: 1, SignCount_2: 0,
	}); err != nil || n != 1 {
		t.Fatalf("UpdateCredentialSignCount acme = %d err=%v", n, err)
	}
	if n, err := q.RevokeCredential(ctx, queries.RevokeCredentialParams{
		OrgID: "acme", CredentialID: sharedCred,
		RevokedAt:  pgtype.Timestamptz{Time: at, Valid: true},
		RevokedSeq: pgtype.Int8{Int64: 1, Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("RevokeCredential acme = %d err=%v", n, err)
	}
	credB, err = q.GetCredential(ctx, queries.GetCredentialParams{OrgID: "beta", CredentialID: sharedCred})
	if err != nil || credB.SignCount != 0 || credB.RevokedAt.Valid {
		t.Errorf("beta credential affected by acme updates: %+v err=%v", credB, err)
	}
	credA, err = q.GetCredential(ctx, queries.GetCredentialParams{OrgID: "acme", CredentialID: sharedCred})
	if err != nil || credA.SignCount != 1 || !credA.RevokedAt.Valid {
		t.Errorf("acme credential updates missing: %+v err=%v", credA, err)
	}
	for org, wantCreds := range map[string]int{"acme": 1, "beta": 2} {
		rows, err := q.ListCredentialsByOrg(ctx, org)
		if err != nil || len(rows) != wantCreds {
			t.Errorf("ListCredentialsByOrg %s = %d err=%v", org, len(rows), err)
			continue
		}
		for _, row := range rows {
			if row.OrgID != org {
				t.Errorf("ListCredentialsByOrg %s returned org %s", org, row.OrgID)
			}
		}
		cnt, err := q.CountCredentialsForOrg(ctx, org)
		if err != nil || cnt != int64(wantCreds) {
			t.Errorf("CountCredentialsForOrg %s = %d err=%v", org, cnt, err)
		}
	}

	// nonce_uses: same nonce is independent per org.
	if err := q.InsertNonceUse(ctx, queries.InsertNonceUseParams{
		OrgID: "beta", CredentialID: sharedCred, Nonce: "nonce-shared",
		Seq: 1, Purpose: "sign_in", Action: "", At: at,
	}); err != nil {
		t.Fatalf("InsertNonceUse beta: %v", err)
	}
	usedA, err := q.NonceUseExists(ctx, queries.NonceUseExistsParams{OrgID: "acme", CredentialID: sharedCred, Nonce: "nonce-shared"})
	if err != nil || usedA {
		t.Errorf("NonceUseExists acme = %v err=%v, want false", usedA, err)
	}
	usedB, err := q.NonceUseExists(ctx, queries.NonceUseExistsParams{OrgID: "beta", CredentialID: sharedCred, Nonce: "nonce-shared"})
	if err != nil || !usedB {
		t.Errorf("NonceUseExists beta = %v err=%v, want true", usedB, err)
	}
	if err := q.InsertNonceUse(ctx, queries.InsertNonceUseParams{
		OrgID: "acme", CredentialID: sharedCred, Nonce: "nonce-shared",
		Seq: 1, Purpose: "sign_in", Action: "", At: at,
	}); err != nil {
		t.Errorf("InsertNonceUse acme same nonce: %v", err)
	}

	// sessions: same session_id in both orgs with globally unique token hashes.
	sharedSession := "ses_" + strings.Repeat("1", 32)
	tokenHashA := bytes.Repeat([]byte{0x31}, 32)
	tokenHashB := bytes.Repeat([]byte{0x32}, 32)
	for _, tc := range []struct {
		org string
		th  []byte
	}{{"acme", tokenHashA}, {"beta", tokenHashB}} {
		if err := q.InsertSession(ctx, queries.InsertSessionParams{
			OrgID: tc.org, SessionID: sharedSession, PersonID: sharedPerson, CredentialID: sharedCred,
			TokenHash: tc.th, CreatedAt: at, ExpiresAt: at.Add(time.Hour), StartedSeq: 1,
		}); err != nil {
			t.Fatalf("InsertSession %s: %v", tc.org, err)
		}
	}
	sessA, err := q.GetSession(ctx, queries.GetSessionParams{OrgID: "acme", SessionID: sharedSession})
	if err != nil || sessA.OrgID != "acme" || !bytes.Equal(sessA.TokenHash, tokenHashA) {
		t.Errorf("GetSession acme = %+v err=%v", sessA, err)
	}
	sessB, err := q.GetSession(ctx, queries.GetSessionParams{OrgID: "beta", SessionID: sharedSession})
	if err != nil || sessB.OrgID != "beta" || !bytes.Equal(sessB.TokenHash, tokenHashB) {
		t.Errorf("GetSession beta = %+v err=%v", sessB, err)
	}
	if _, err := q.GetSessionByTokenHash(ctx, queries.GetSessionByTokenHashParams{OrgID: "acme", TokenHash: tokenHashB}); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("GetSessionByTokenHash wrong org = %v, want ErrNoRows", err)
	}
	anyA, err := q.GetSessionByTokenHashAnyOrg(ctx, tokenHashA)
	if err != nil || anyA.OrgID != "acme" {
		t.Errorf("GetSessionByTokenHashAnyOrg acme hash = %+v err=%v", anyA, err)
	}
	anyB, err := q.GetSessionByTokenHashAnyOrg(ctx, tokenHashB)
	if err != nil || anyB.OrgID != "beta" {
		t.Errorf("GetSessionByTokenHashAnyOrg beta hash = %+v err=%v", anyB, err)
	}
	if n, err := q.EndSession(ctx, queries.EndSessionParams{
		OrgID: "acme", SessionID: sharedSession,
		EndedAt: pgtype.Timestamptz{Time: at, Valid: true}, EndedSeq: pgtype.Int8{Int64: 2, Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("EndSession acme = %d err=%v", n, err)
	}
	sessB, err = q.GetSession(ctx, queries.GetSessionParams{OrgID: "beta", SessionID: sharedSession})
	if err != nil || sessB.EndedAt.Valid {
		t.Errorf("EndSession acme affected beta: %+v err=%v", sessB, err)
	}
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.sessions (org_id, session_id, person_id, credential_id, token_hash, created_at, expires_at, started_seq)
		VALUES ('beta', 'ses_dup', $1, $2, $3, $4, $5, 1)`,
		sharedPerson, sharedCred, tokenHashA, at, at.Add(time.Hour)); err == nil {
		t.Error("duplicate session token hash across orgs succeeded, want unique violation")
	}

	// enroll invites/challenges: same ids in both orgs, org-scoped updates and
	// counts; token-hash lookup is global because the hash is unique.
	sharedInvite := "inv_" + strings.Repeat("1", 32)
	sharedProposal := "prp_" + strings.Repeat("1", 32)
	inviteHashA := bytes.Repeat([]byte{0x41}, 32)
	inviteHashB := bytes.Repeat([]byte{0x42}, 32)
	for _, tc := range []struct {
		org, login string
		th         []byte
	}{{"acme", "shared-acme", inviteHashA}, {"beta", "shared-beta", inviteHashB}} {
		if err := q.InsertEnrollInvite(ctx, queries.InsertEnrollInviteParams{
			OrgID: tc.org, InviteID: sharedInvite, TokenHash: tc.th, Kind: "enroll",
			PersonID: sharedPerson, ApprovedGithubLogin: tc.login,
			ExpiresAt: at.Add(15 * time.Minute), CreatedAt: at, CreatedBy: "test",
			ProposalID: pgtype.Text{String: sharedProposal, Valid: true},
		}); err != nil {
			t.Fatalf("InsertEnrollInvite %s: %v", tc.org, err)
		}
	}
	invA, err := q.GetEnrollInviteByTokenHash(ctx, inviteHashA)
	if err != nil || invA.OrgID != "acme" || invA.ApprovedGithubLogin != "shared-acme" {
		t.Errorf("GetEnrollInviteByTokenHash acme = %+v err=%v", invA, err)
	}
	invB, err := q.GetEnrollInviteByTokenHash(ctx, inviteHashB)
	if err != nil || invB.OrgID != "beta" || invB.ApprovedGithubLogin != "shared-beta" {
		t.Errorf("GetEnrollInviteByTokenHash beta = %+v err=%v", invB, err)
	}
	for _, org := range []string{"acme", "beta"} {
		cnt, err := q.CountEnrollInvitesForProposal(ctx, queries.CountEnrollInvitesForProposalParams{
			OrgID: org, ProposalID: pgtype.Text{String: sharedProposal, Valid: true},
		})
		if err != nil || cnt != 1 {
			t.Errorf("CountEnrollInvitesForProposal %s = %d err=%v", org, cnt, err)
		}
		cnt, err = q.CountEnrollInvitesForOrg(ctx, org)
		if err != nil || cnt != 1 {
			t.Errorf("CountEnrollInvitesForOrg %s = %d err=%v", org, cnt, err)
		}
	}
	if n, err := q.MarkEnrollInviteRedeemed(ctx, queries.MarkEnrollInviteRedeemedParams{
		OrgID: "acme", InviteID: sharedInvite,
		RedeemedAt: pgtype.Timestamptz{Time: at.Add(time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkEnrollInviteRedeemed acme = %d err=%v", n, err)
	}
	if n, err := q.ConsumeEnrollInvite(ctx, queries.ConsumeEnrollInviteParams{
		OrgID: "acme", InviteID: sharedInvite,
		ConsumedAt: pgtype.Timestamptz{Time: at.Add(2 * time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("ConsumeEnrollInvite acme = %d err=%v", n, err)
	}
	invB, err = q.GetEnrollInviteByTokenHash(ctx, inviteHashB)
	if err != nil || invB.RedeemedAt.Valid || invB.ConsumedAt.Valid {
		t.Errorf("acme invite consume affected beta: %+v err=%v", invB, err)
	}
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (org_id, invite_id, token_hash, kind, person_id, approved_github_login, expires_at, created_at, created_by)
		VALUES ('beta', 'inv_dup', $1, 'enroll', $2, 'dup', $3, $4, 'test')`,
		inviteHashA, sharedPerson, at.Add(time.Minute), at); err == nil {
		t.Error("duplicate invite token hash across orgs succeeded, want unique violation")
	}
	sharedChallenge := "chl_" + strings.Repeat("1", 32)
	challengeA := bytes.Repeat([]byte{0x51}, 32)
	challengeB := bytes.Repeat([]byte{0x52}, 32)
	for _, tc := range []struct {
		org string
		ch  []byte
	}{{"acme", challengeA}, {"beta", challengeB}} {
		if err := q.InsertEnrollChallenge(ctx, queries.InsertEnrollChallengeParams{
			OrgID: tc.org, ChallengeID: sharedChallenge, InviteID: sharedInvite,
			Challenge: tc.ch, ExpiresAt: at.Add(10 * time.Minute), CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertEnrollChallenge %s: %v", tc.org, err)
		}
	}
	chA, err := q.GetEnrollChallenge(ctx, queries.GetEnrollChallengeParams{OrgID: "acme", ChallengeID: sharedChallenge})
	if err != nil || chA.OrgID != "acme" || !bytes.Equal(chA.Challenge, challengeA) {
		t.Errorf("GetEnrollChallenge acme = %+v err=%v", chA, err)
	}
	chB, err := q.GetEnrollChallenge(ctx, queries.GetEnrollChallengeParams{OrgID: "beta", ChallengeID: sharedChallenge})
	if err != nil || chB.OrgID != "beta" || !bytes.Equal(chB.Challenge, challengeB) {
		t.Errorf("GetEnrollChallenge beta = %+v err=%v", chB, err)
	}
	if n, err := q.ConsumeEnrollChallenge(ctx, queries.ConsumeEnrollChallengeParams{
		OrgID: "acme", ChallengeID: sharedChallenge,
		ConsumedAt: pgtype.Timestamptz{Time: at.Add(time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("ConsumeEnrollChallenge acme = %d err=%v", n, err)
	}
	chB, err = q.GetEnrollChallenge(ctx, queries.GetEnrollChallengeParams{OrgID: "beta", ChallengeID: sharedChallenge})
	if err != nil || chB.ConsumedAt.Valid {
		t.Errorf("ConsumeEnrollChallenge acme affected beta: %+v err=%v", chB, err)
	}
}

func TestS_235_2_StoreRosterAndRepoIdentitiesOrgScoped(t *testing.T) {
	ctx, _, app := s235Pool(t)
	q := queries.New(app)
	at := s235Base

	// persons removal: same person_id in both orgs; MarkPersonRemoved only
	// touches the named org and only while the person is still active.
	sharedPerson := "per_" + strings.Repeat("6", 32)
	for _, tc := range []struct{ org, role string }{{"acme", "admin"}, {"beta", "member"}} {
		if err := q.InsertPerson(ctx, queries.InsertPersonParams{
			OrgID: tc.org, PersonID: sharedPerson, Roles: []string{tc.role}, AddedSeq: 1, AddedAt: at,
		}); err != nil {
			t.Fatalf("InsertPerson %s: %v", tc.org, err)
		}
	}
	if n, err := q.MarkPersonRemoved(ctx, queries.MarkPersonRemovedParams{
		OrgID: "acme", PersonID: sharedPerson,
		RemovedSeq: pgtype.Int8{Int64: 3, Valid: true},
		RemovedAt:  pgtype.Timestamptz{Time: at.Add(time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkPersonRemoved acme = %d err=%v, want 1", n, err)
	}
	removedA, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: "acme", PersonID: sharedPerson})
	if err != nil || !removedA.RemovedSeq.Valid || removedA.RemovedSeq.Int64 != 3 ||
		!removedA.RemovedAt.Valid || !removedA.RemovedAt.Time.Equal(at.Add(time.Minute)) {
		t.Errorf("GetPerson acme removed = %+v err=%v", removedA, err)
	}
	activeB, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: "beta", PersonID: sharedPerson})
	if err != nil || activeB.RemovedSeq.Valid || activeB.RemovedAt.Valid {
		t.Errorf("MarkPersonRemoved acme affected beta: %+v err=%v", activeB, err)
	}
	if n, err := q.MarkPersonRemoved(ctx, queries.MarkPersonRemovedParams{
		OrgID: "acme", PersonID: sharedPerson,
		RemovedSeq: pgtype.Int8{Int64: 9, Valid: true},
		RemovedAt:  pgtype.Timestamptz{Time: at.Add(9 * time.Minute), Valid: true},
	}); err != nil || n != 0 {
		t.Errorf("MarkPersonRemoved acme second call = %d err=%v, want 0", n, err)
	}
	if n, err := q.MarkPersonRemoved(ctx, queries.MarkPersonRemovedParams{
		OrgID: "beta", PersonID: sharedPerson,
		RemovedSeq: pgtype.Int8{Int64: 4, Valid: true},
		RemovedAt:  pgtype.Timestamptz{Time: at.Add(2 * time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkPersonRemoved beta = %d err=%v, want 1", n, err)
	}
	removedA, err = q.GetPerson(ctx, queries.GetPersonParams{OrgID: "acme", PersonID: sharedPerson})
	if err != nil || !removedA.RemovedSeq.Valid || removedA.RemovedSeq.Int64 != 3 ||
		!removedA.RemovedAt.Valid || !removedA.RemovedAt.Time.Equal(at.Add(time.Minute)) {
		t.Errorf("MarkPersonRemoved beta changed acme: %+v err=%v", removedA, err)
	}
	removedB, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: "beta", PersonID: sharedPerson})
	if err != nil || !removedB.RemovedSeq.Valid || removedB.RemovedSeq.Int64 != 4 ||
		!removedB.RemovedAt.Valid || !removedB.RemovedAt.Time.Equal(at.Add(2*time.Minute)) {
		t.Errorf("GetPerson beta removed = %+v err=%v", removedB, err)
	}

	// person_access: same org/person/seq primary key in both orgs with
	// different proposal/authority/access data; ListPersonAccessForOrg
	// returns only the asked org's rows in (person_id, seq) order.
	sharedProposal := "prp_" + strings.Repeat("6", 32)
	accessA := []byte(`{"scope":"acme"}`)
	accessB := []byte(`{"scope":"beta"}`)
	accessB2 := []byte(`{"scope":"beta-2"}`)
	for _, tc := range []struct {
		org, permission string
		seq, prev, auth int64
		access          []byte
	}{
		{"acme", "people.propose", 1, 0, 1, accessA},
		{"beta", "policy.propose", 1, 0, 1, accessB},
		{"beta", "people.propose", 2, 1, 2, accessB2},
	} {
		if err := q.InsertPersonAccess(ctx, queries.InsertPersonAccessParams{
			OrgID: tc.org, PersonID: sharedPerson, Seq: tc.seq, PreviousSeq: tc.prev,
			ProposalID: sharedProposal, AuthorityPermission: tc.permission,
			AuthoritySeq: tc.auth, Access: tc.access, At: at,
		}); err != nil {
			t.Fatalf("InsertPersonAccess %s seq %d: %v", tc.org, tc.seq, err)
		}
	}
	listA, err := q.ListPersonAccessForOrg(ctx, "acme")
	if err != nil || len(listA) != 1 {
		t.Fatalf("ListPersonAccessForOrg acme = %+v err=%v", listA, err)
	}
	rowA := listA[0]
	if rowA.OrgID != "acme" || rowA.PersonID != sharedPerson || rowA.Seq != 1 ||
		rowA.PreviousSeq != 0 || rowA.ProposalID != sharedProposal ||
		rowA.AuthorityPermission != "people.propose" || rowA.AuthoritySeq != 1 ||
		!bytes.Equal(rowA.Access, accessA) || !rowA.At.Equal(at) {
		t.Errorf("ListPersonAccessForOrg acme row = %+v", rowA)
	}
	listB, err := q.ListPersonAccessForOrg(ctx, "beta")
	if err != nil || len(listB) != 2 {
		t.Fatalf("ListPersonAccessForOrg beta = %+v err=%v", listB, err)
	}
	for i, want := range []struct {
		seq, prev, auth int64
		permission      string
		access          []byte
	}{
		{1, 0, 1, "policy.propose", accessB},
		{2, 1, 2, "people.propose", accessB2},
	} {
		row := listB[i]
		if row.OrgID != "beta" || row.PersonID != sharedPerson || row.Seq != want.seq ||
			row.PreviousSeq != want.prev || row.ProposalID != sharedProposal ||
			row.AuthorityPermission != want.permission || row.AuthoritySeq != want.auth ||
			!bytes.Equal(row.Access, want.access) || !row.At.Equal(at) {
			t.Errorf("ListPersonAccessForOrg beta row %d = %+v", i, row)
		}
	}
	if empty, err := q.ListPersonAccessForOrg(ctx, "gamma"); err != nil || len(empty) != 0 {
		t.Errorf("ListPersonAccessForOrg gamma = %+v err=%v, want empty", empty, err)
	}

	// repo_identities: same repo_id/seq primary key in both orgs with
	// different names; ListRepoIdentitiesForOrg returns only the asked org's
	// rows in (seq, repo_id) order.
	for _, tc := range []struct {
		org, name string
		repoID    int64
		seq       int64
	}{
		{"acme", "acme-app", 101, 1},
		{"beta", "beta-app", 101, 1},
		{"beta", "beta-other", 202, 2},
	} {
		if err := q.InsertRepoIdentity(ctx, queries.InsertRepoIdentityParams{
			OrgID: tc.org, RepoID: tc.repoID, Name: tc.name, Seq: tc.seq, At: at,
		}); err != nil {
			t.Fatalf("InsertRepoIdentity %s repo %d seq %d: %v", tc.org, tc.repoID, tc.seq, err)
		}
	}
	reposA, err := q.ListRepoIdentitiesForOrg(ctx, "acme")
	if err != nil || len(reposA) != 1 {
		t.Fatalf("ListRepoIdentitiesForOrg acme = %+v err=%v", reposA, err)
	}
	if reposA[0].OrgID != "acme" || reposA[0].RepoID != 101 || reposA[0].Name != "acme-app" ||
		reposA[0].Seq != 1 || !reposA[0].At.Equal(at) {
		t.Errorf("ListRepoIdentitiesForOrg acme row = %+v", reposA[0])
	}
	reposB, err := q.ListRepoIdentitiesForOrg(ctx, "beta")
	if err != nil || len(reposB) != 2 {
		t.Fatalf("ListRepoIdentitiesForOrg beta = %+v err=%v", reposB, err)
	}
	for i, want := range []struct {
		repoID int64
		name   string
		seq    int64
	}{{101, "beta-app", 1}, {202, "beta-other", 2}} {
		row := reposB[i]
		if row.OrgID != "beta" || row.RepoID != want.repoID || row.Name != want.name ||
			row.Seq != want.seq || !row.At.Equal(at) {
			t.Errorf("ListRepoIdentitiesForOrg beta row %d = %+v", i, row)
		}
	}
	if empty, err := q.ListRepoIdentitiesForOrg(ctx, "gamma"); err != nil || len(empty) != 0 {
		t.Errorf("ListRepoIdentitiesForOrg gamma = %+v err=%v, want empty", empty, err)
	}
}

func TestS_235_3_StoreProposalsAndReleasesOrgScoped(t *testing.T) {
	ctx, _, app := s235Pool(t)
	q := queries.New(app)
	at := s235Base

	sharedProposal := "prp_" + strings.Repeat("3", 32)
	hash64 := strings.Repeat("a", 64)
	baseHash := strings.Repeat("b", 64)
	for _, tc := range []struct{ org, action, digest string }{
		{"acme", "person.add", strings.Repeat("A", 43)},
		{"beta", "key.enroll", strings.Repeat("B", 43)},
	} {
		if err := q.InsertProposal(ctx, queries.InsertProposalParams{
			OrgID: tc.org, ProposalID: sharedProposal, ActionType: tc.action,
			ActionBody: []byte(`{"type":"` + tc.action + `"}`), ActionHash: hash64,
			Digest: tc.digest, BasePolicyHash: baseHash, PolicyHash: "",
			AppliesAt: at.Unix(), ExpiresAt: at.Add(24 * time.Hour).Unix(),
			CreatedSeq: 1, CreatedAt: at, Status: "pending", QuorumRequired: 1,
			ProposerPersonID: "", IdempotencyKey: pgtype.Text{String: "shared-idem", Valid: true},
		}); err != nil {
			t.Fatalf("InsertProposal %s: %v", tc.org, err)
		}
	}
	for _, tc := range []struct{ org, action string }{{"acme", "person.add"}, {"beta", "key.enroll"}} {
		p, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: tc.org, ProposalID: sharedProposal})
		if err != nil || p.OrgID != tc.org || p.ActionType != tc.action || p.Status != "pending" {
			t.Errorf("GetProposal %s = %+v err=%v", tc.org, p, err)
		}
		byKey, err := q.GetProposalByIdempotencyKey(ctx, queries.GetProposalByIdempotencyKeyParams{
			OrgID: tc.org, IdempotencyKey: pgtype.Text{String: "shared-idem", Valid: true},
		})
		if err != nil || byKey.OrgID != tc.org || byKey.ProposalID != sharedProposal || byKey.ActionType != tc.action {
			t.Errorf("GetProposalByIdempotencyKey %s = %+v err=%v", tc.org, byKey, err)
		}
		list, err := q.ListProposalsForOrg(ctx, tc.org)
		if err != nil || len(list) != 1 || list[0].OrgID != tc.org || list[0].ActionType != tc.action {
			t.Errorf("ListProposalsForOrg %s = %+v err=%v", tc.org, list, err)
		}
		open, err := q.ListOpenProposalsForOrg(ctx, tc.org)
		if err != nil || len(open) != 1 || open[0].OrgID != tc.org {
			t.Errorf("ListOpenProposalsForOrg %s = %+v err=%v", tc.org, open, err)
		}
	}
	orgList, err := q.ListProposalOrgs(ctx)
	if err != nil || strings.Join(orgList, ",") != "acme,beta" {
		t.Errorf("ListProposalOrgs = %v err=%v", orgList, err)
	}

	// Approvals: same proposal/seq in both orgs, distinct approvers.
	for _, tc := range []struct{ org, person, cred, digest string }{
		{"acme", "per_" + strings.Repeat("a", 32), "acme-cred", strings.Repeat("A", 43)},
		{"beta", "per_" + strings.Repeat("b", 32), "beta-cred", strings.Repeat("B", 43)},
	} {
		if err := q.InsertProposalApproval(ctx, queries.InsertProposalApprovalParams{
			OrgID: tc.org, ProposalID: sharedProposal, PersonID: tc.person,
			CredentialID: tc.cred, Digest: tc.digest, SignedAt: at, Seq: 1,
		}); err != nil {
			t.Fatalf("InsertProposalApproval %s: %v", tc.org, err)
		}
	}
	for _, tc := range []struct{ org, person string }{
		{"acme", "per_" + strings.Repeat("a", 32)},
		{"beta", "per_" + strings.Repeat("b", 32)},
	} {
		approvals, err := q.ListProposalApprovals(ctx, queries.ListProposalApprovalsParams{OrgID: tc.org, ProposalID: sharedProposal})
		if err != nil || len(approvals) != 1 || approvals[0].OrgID != tc.org || approvals[0].PersonID != tc.person {
			t.Errorf("ListProposalApprovals %s = %+v err=%v", tc.org, approvals, err)
		}
		people, err := q.CountProposalApprovalPeople(ctx, queries.CountProposalApprovalPeopleParams{OrgID: tc.org, ProposalID: sharedProposal})
		if err != nil || people != 1 {
			t.Errorf("CountProposalApprovalPeople %s = %d err=%v", tc.org, people, err)
		}
	}

	// Status transitions are org-scoped.
	if n, err := q.MarkProposalApproved(ctx, queries.MarkProposalApprovedParams{OrgID: "acme", ProposalID: sharedProposal}); err != nil || n != 1 {
		t.Fatalf("MarkProposalApproved acme = %d err=%v", n, err)
	}
	openA, err := q.ListOpenProposalsForOrg(ctx, "acme")
	if err != nil || len(openA) != 1 || openA[0].Status != "approved" {
		t.Errorf("ListOpenProposalsForOrg acme after approve = %+v err=%v", openA, err)
	}
	openB, err := q.ListOpenProposalsForOrg(ctx, "beta")
	if err != nil || len(openB) != 1 || openB[0].Status != "pending" {
		t.Errorf("ListOpenProposalsForOrg beta after acme approve = %+v err=%v", openB, err)
	}
	if n, err := q.MarkProposalApplied(ctx, queries.MarkProposalAppliedParams{
		OrgID: "acme", ProposalID: sharedProposal,
		AppliedSeq: pgtype.Int8{Int64: 2, Valid: true}, AppliedAt: pgtype.Timestamptz{Time: at.Add(time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkProposalApplied acme = %d err=%v", n, err)
	}
	openA, err = q.ListOpenProposalsForOrg(ctx, "acme")
	if err != nil || len(openA) != 0 {
		t.Errorf("ListOpenProposalsForOrg acme after apply = %+v err=%v", openA, err)
	}
	openB, err = q.ListOpenProposalsForOrg(ctx, "beta")
	if err != nil || len(openB) != 1 || openB[0].Status != "pending" {
		t.Errorf("ListOpenProposalsForOrg beta after acme apply = %+v err=%v", openB, err)
	}
	if n, err := q.MarkProposalSuperseded(ctx, queries.MarkProposalSupersededParams{
		OrgID: "beta", ProposalID: sharedProposal,
		SupersededSeq:    pgtype.Int8{Int64: 2, Valid: true},
		SupersededAt:     pgtype.Timestamptz{Time: at.Add(2 * time.Minute), Valid: true},
		SupersededReason: pgtype.Text{String: "stale_base", Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkProposalSuperseded beta = %d err=%v", n, err)
	}
	openB, err = q.ListOpenProposalsForOrg(ctx, "beta")
	if err != nil || len(openB) != 0 {
		t.Errorf("ListOpenProposalsForOrg beta after supersede = %+v err=%v", openB, err)
	}
	pA, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: "acme", ProposalID: sharedProposal})
	if err != nil || pA.Status != "applied" || !pA.AppliedSeq.Valid || pA.SupersededSeq.Valid {
		t.Errorf("acme proposal final = %+v err=%v", pA, err)
	}
	pB, err := q.GetProposal(ctx, queries.GetProposalParams{OrgID: "beta", ProposalID: sharedProposal})
	if err != nil || pB.Status != "superseded" || pB.AppliedSeq.Valid || !pB.SupersededSeq.Valid || pB.SupersededReason.String != "stale_base" {
		t.Errorf("beta proposal final = %+v err=%v", pB, err)
	}

	// Release requests and idempotency rows: same ids/key in both orgs.
	sharedRelease := "rrq_" + strings.Repeat("3", 32)
	decisionA := strings.Repeat("a", 64)
	decisionB := strings.Repeat("b", 64)
	for _, tc := range []struct {
		org, decision, nonce string
		pr                   int64
		head                 string
	}{
		{"acme", decisionA, strings.Repeat("N", 43), 1, strings.Repeat("1", 40)},
		{"beta", decisionB, strings.Repeat("M", 43), 2, strings.Repeat("2", 40)},
	} {
		if err := q.InsertReleaseRequest(ctx, queries.InsertReleaseRequestParams{
			OrgID: tc.org, ReleaseRequestID: sharedRelease, DecisionID: tc.decision,
			Repo: "app", Pr: tc.pr, HeadSha: tc.head, BaseSha: strings.Repeat("0", 40),
			PolicyHash: strings.Repeat("c", 64), Nonce: tc.nonce,
			Expires: at.Add(time.Hour).Unix(), CreatedSeq: 1, CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertReleaseRequest %s: %v", tc.org, err)
		}
	}
	for _, tc := range []struct {
		org, decision string
		pr            int64
	}{{"acme", decisionA, 1}, {"beta", decisionB, 2}} {
		r, err := q.GetReleaseRequestByID(ctx, queries.GetReleaseRequestByIDParams{OrgID: tc.org, ReleaseRequestID: sharedRelease})
		if err != nil || r.OrgID != tc.org || r.DecisionID != tc.decision || r.Pr != tc.pr {
			t.Errorf("GetReleaseRequestByID %s = %+v err=%v", tc.org, r, err)
		}
		latest, err := q.LatestReleaseRequestForDecision(ctx, queries.LatestReleaseRequestForDecisionParams{OrgID: tc.org, DecisionID: tc.decision})
		if err != nil || latest.OrgID != tc.org || latest.ReleaseRequestID != sharedRelease {
			t.Errorf("LatestReleaseRequestForDecision %s = %+v err=%v", tc.org, latest, err)
		}
	}
	otherDecision := map[string]string{"acme": decisionB, "beta": decisionA}
	for org, dec := range otherDecision {
		if _, err := q.LatestReleaseRequestForDecision(ctx, queries.LatestReleaseRequestForDecisionParams{OrgID: org, DecisionID: dec}); !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("LatestReleaseRequestForDecision %s for other org decision = %v, want ErrNoRows", org, err)
		}
	}

	for _, tc := range []struct {
		org, resource string
		hash          []byte
	}{{"acme", "res-acme", bytes.Repeat([]byte{0x71}, 32)}, {"beta", "res-beta", bytes.Repeat([]byte{0x72}, 32)}} {
		if err := q.InsertIdempotency(ctx, queries.InsertIdempotencyParams{
			OrgID: tc.org, Operation: "createReleaseRequest", IdempotencyKey: "shared-key",
			RequestHash: tc.hash, ResourceID: tc.resource, CreatedAt: at,
		}); err != nil {
			t.Fatalf("InsertIdempotency %s: %v", tc.org, err)
		}
		row, err := q.GetIdempotency(ctx, queries.GetIdempotencyParams{OrgID: tc.org, Operation: "createReleaseRequest", IdempotencyKey: "shared-key"})
		if err != nil || row.OrgID != tc.org || row.ResourceID != tc.resource || !bytes.Equal(row.RequestHash, tc.hash) {
			t.Errorf("GetIdempotency %s = %+v err=%v", tc.org, row, err)
		}
	}
	if err := q.InsertIdempotency(ctx, queries.InsertIdempotencyParams{
		OrgID: "acme", Operation: "createReleaseRequest", IdempotencyKey: "shared-key",
		RequestHash: bytes.Repeat([]byte{0x73}, 32), ResourceID: "dup", CreatedAt: at,
	}); err == nil {
		t.Error("duplicate idempotency key within one org succeeded")
	}
}

func TestS_235_4_StoreFlowDecisionAndRunQueriesOrgScoped(t *testing.T) {
	ctx, admin, app := s235Pool(t)
	q := queries.New(app)
	cutoff := s235Base.Add(-time.Hour)

	// acme events are older than cutoff; beta events are recent. The run rate
	// and spend queries join events by org + seq, so a dropped org predicate
	// would leak beta's recent timestamp into acme.
	s235Append(t, ctx, app, "acme", s235Base.Add(-2*time.Hour), map[string]any{"i": 1}, map[string]any{"i": 2})
	s235Append(t, ctx, app, "beta", s235Base, map[string]any{"i": 1}, map[string]any{"i": 2})

	policyHash := strings.Repeat("c", 64)
	for _, org := range []string{"acme", "beta"} {
		if err := q.InsertPolicyVersion(ctx, queries.InsertPolicyVersionParams{
			OrgID: org, PolicyHash: policyHash, Seq: 1, Body: []byte(`{"policy":"` + org + `"}`),
		}); err != nil {
			t.Fatalf("InsertPolicyVersion %s: %v", org, err)
		}
	}
	for _, org := range []string{"acme", "beta"} {
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.policy_versions WHERE org_id=$1 AND policy_hash=$2`, org, policyHash).Scan(&n); err != nil || n != 1 {
			t.Errorf("policy_versions %s count = %d err=%v", org, n, err)
		}
	}
	// PolicyVersionOrgs is the ingest manager's global discovery query: it
	// lists every org with a policy and never duplicates or drops one.
	policyOrgs, err := q.PolicyVersionOrgs(ctx)
	if err != nil || strings.Join(policyOrgs, ",") != "acme,beta" {
		t.Errorf("PolicyVersionOrgs = %v err=%v, want acme,beta", policyOrgs, err)
	}

	// Same decision id/key in both orgs with different row data.
	sharedDecision := strings.Repeat("d", 64)
	sharedInputA := strings.Repeat("e", 64)
	sharedInputB := strings.Repeat("f", 64)
	for _, tc := range []struct {
		org, class, input string
	}{{"acme", "ordinary", sharedInputA}, {"beta", "sensitive", sharedInputB}} {
		if err := q.InsertDecision(ctx, queries.InsertDecisionParams{
			OrgID: tc.org, DecisionID: sharedDecision, Repo: "app", Pr: 3,
			HeadSha: strings.Repeat("1", 40), BaseSha: strings.Repeat("2", 40),
			PolicyHash: policyHash, Class: tc.class, SnapshotSeq: 1,
			InputHash: tc.input, OpenedSeq: 1,
		}); err != nil {
			t.Fatalf("InsertDecision %s: %v", tc.org, err)
		}
	}
	if n, err := q.MarkDecisionRecorded(ctx, queries.MarkDecisionRecordedParams{
		OrgID: "beta", DecisionID: sharedDecision,
		Outcome: pgtype.Text{String: "held", Valid: true}, Complete: true, Valid: true,
		RecordedSeq: pgtype.Int8{Int64: 2, Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkDecisionRecorded beta = %d err=%v", n, err)
	}

	for _, tc := range []struct{ org, class, outcome string }{
		{"acme", "ordinary", ""},
		{"beta", "sensitive", "held"},
	} {
		d, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: tc.org, DecisionID: sharedDecision})
		if err != nil || d.OrgID != tc.org || d.Class != tc.class {
			t.Errorf("GetDecisionByID %s = %+v err=%v", tc.org, d, err)
		}
		if tc.outcome == "" {
			if d.Outcome.Valid {
				t.Errorf("acme decision unexpectedly recorded: %+v", d)
			}
		} else if !d.Outcome.Valid || d.Outcome.String != tc.outcome || !d.Valid {
			t.Errorf("beta decision = %+v, want outcome %s", d, tc.outcome)
		}
		tx, err := app.BeginTx(ctx, pgx.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = queries.New(tx).GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{OrgID: tc.org, DecisionID: sharedDecision})
		_ = tx.Rollback(context.Background())
		if err != nil {
			t.Errorf("GetDecisionByIDForUpdate %s: %v", tc.org, err)
		}
		byKey, err := q.GetDecisionByKey(ctx, queries.GetDecisionByKeyParams{
			OrgID: tc.org, Repo: "app", HeadSha: strings.Repeat("1", 40),
			BaseSha: strings.Repeat("2", 40), PolicyHash: policyHash,
		})
		if err != nil || byKey.OrgID != tc.org || byKey.Class != tc.class {
			t.Errorf("GetDecisionByKey %s = %+v err=%v", tc.org, byKey, err)
		}
		page, err := q.ListLatestDecisionPerPRPage(ctx, queries.ListLatestDecisionPerPRPageParams{
			OrgID: tc.org, Column2: 0, Column3: "", Column4: "", Column5: 10,
		})
		if err != nil || len(page) != 1 || page[0].OrgID != tc.org || page[0].Class != tc.class {
			t.Errorf("ListLatestDecisionPerPRPage %s = %+v err=%v", tc.org, page, err)
		}
		forPR, err := q.ListDecisionsForPR(ctx, queries.ListDecisionsForPRParams{
			OrgID: tc.org, Column2: "APP", Column3: 3, Column4: 10,
		})
		if err != nil || len(forPR) != 1 || forPR[0].OrgID != tc.org || forPR[0].Class != tc.class {
			t.Errorf("ListDecisionsForPR %s = %+v err=%v", tc.org, forPR, err)
		}
		latest, err := q.GetLatestDecisionForPR(ctx, queries.GetLatestDecisionForPRParams{OrgID: tc.org, Column2: "app", Column3: 3})
		if err != nil || latest.OrgID != tc.org || latest.Class != tc.class {
			t.Errorf("GetLatestDecisionForPR %s = %+v err=%v", tc.org, latest, err)
		}
	}
	if n, err := q.MarkDecisionRecorded(ctx, queries.MarkDecisionRecordedParams{
		OrgID: "acme", DecisionID: sharedDecision,
		Outcome: pgtype.Text{String: "approved", Valid: true}, Complete: true, Valid: true,
		RecordedSeq: pgtype.Int8{Int64: 2, Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkDecisionRecorded acme = %d err=%v", n, err)
	}
	betaDecision, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: "beta", DecisionID: sharedDecision})
	if err != nil || betaDecision.Outcome.String != "held" {
		t.Errorf("acme MarkDecisionRecorded changed beta: %+v err=%v", betaDecision, err)
	}

	// Runs and verdicts: same run id/check in both orgs with different
	// provider/model/cost; a verdict pointing at the other org's run must not
	// join it.
	runShared := strings.Repeat("1", 64)
	runBetaOnly := strings.Repeat("2", 64)
	for _, tc := range []struct {
		org, provider, model, output string
		cost                         int64
	}{
		{"acme", "acme-provider", "acme-model", strings.Repeat("3", 64), 100},
		{"beta", "beta-provider", "beta-model", strings.Repeat("4", 64), 700},
	} {
		if err := q.InsertRun(ctx, queries.InsertRunParams{
			OrgID: tc.org, RunID: runShared, DecisionID: sharedDecision, CheckID: "c1",
			InputHash: sharedInputA, Attempts: 1, Outcome: "deny", Error: "",
			Provider: tc.provider, Model: tc.model, OutputDigest: tc.output,
			CostMicros: tc.cost, TokensIn: 3, TokensOut: 4, LatencyMs: 5, Seq: 1,
		}); err != nil {
			t.Fatalf("InsertRun %s: %v", tc.org, err)
		}
	}
	if err := q.InsertRun(ctx, queries.InsertRunParams{
		OrgID: "beta", RunID: runBetaOnly, DecisionID: sharedDecision, CheckID: "c2",
		InputHash: sharedInputB, Attempts: 1, Outcome: "pass", Error: "",
		Provider: "beta-provider-2", Model: "beta-model-2", OutputDigest: strings.Repeat("5", 64),
		CostMicros: 900, TokensIn: 1, TokensOut: 2, LatencyMs: 3, Seq: 1,
	}); err != nil {
		t.Fatalf("InsertRun beta only: %v", err)
	}
	for _, tc := range []struct{ org, kind1, kind2 string }{
		{"acme", "deny", "pass"},
		{"beta", "grey", "pass"},
	} {
		if err := q.InsertVerdict(ctx, queries.InsertVerdictParams{
			OrgID: tc.org, DecisionID: sharedDecision, CheckID: "c1", Kind: tc.kind1, RunID: runShared, At: 100, Seq: 1,
		}); err != nil {
			t.Fatalf("InsertVerdict c1 %s: %v", tc.org, err)
		}
		if err := q.InsertVerdict(ctx, queries.InsertVerdictParams{
			OrgID: tc.org, DecisionID: sharedDecision, CheckID: "c2", Kind: tc.kind2, RunID: runBetaOnly, At: 101, Seq: 2,
		}); err != nil {
			t.Fatalf("InsertVerdict c2 %s: %v", tc.org, err)
		}
	}
	vA, err := q.GetVerdict(ctx, queries.GetVerdictParams{OrgID: "acme", DecisionID: sharedDecision, CheckID: "c1"})
	if err != nil || vA.OrgID != "acme" || vA.Kind != "deny" {
		t.Errorf("GetVerdict acme = %+v err=%v", vA, err)
	}
	vB, err := q.GetVerdict(ctx, queries.GetVerdictParams{OrgID: "beta", DecisionID: sharedDecision, CheckID: "c1"})
	if err != nil || vB.OrgID != "beta" || vB.Kind != "grey" {
		t.Errorf("GetVerdict beta = %+v err=%v", vB, err)
	}
	verdictsA, err := q.ListVerdictsWithRuns(ctx, queries.ListVerdictsWithRunsParams{OrgID: "acme", DecisionID: sharedDecision})
	if err != nil || len(verdictsA) != 2 {
		t.Fatalf("ListVerdictsWithRuns acme = %+v err=%v", verdictsA, err)
	}
	if verdictsA[0].CheckID != "c1" || verdictsA[0].RunProvider.String != "acme-provider" || verdictsA[0].RunCostMicros.Int64 != 100 {
		t.Errorf("acme c1 verdict joined wrong run: %+v", verdictsA[0])
	}
	if verdictsA[1].CheckID != "c2" || verdictsA[1].RunRunID.Valid {
		t.Errorf("acme c2 verdict joined beta-only run: %+v", verdictsA[1])
	}
	verdictsB, err := q.ListVerdictsWithRuns(ctx, queries.ListVerdictsWithRunsParams{OrgID: "beta", DecisionID: sharedDecision})
	if err != nil || len(verdictsB) != 2 {
		t.Fatalf("ListVerdictsWithRuns beta = %+v err=%v", verdictsB, err)
	}
	if verdictsB[0].RunProvider.String != "beta-provider" || verdictsB[0].RunCostMicros.Int64 != 700 {
		t.Errorf("beta c1 verdict = %+v", verdictsB[0])
	}
	if verdictsB[1].RunProvider.String != "beta-provider-2" || verdictsB[1].RunCostMicros.Int64 != 900 {
		t.Errorf("beta c2 verdict = %+v", verdictsB[1])
	}

	// Rate and spend queries: acme's event is older than cutoff; beta's is
	// recent. Cross-org event joins would produce nonzero acme results or
	// doubled beta sums.
	recentA, err := q.CountRecentRunsForPR(ctx, queries.CountRecentRunsForPRParams{OrgID: "acme", Column2: "app", Column3: 3, Column4: "c1", Column5: cutoff})
	if err != nil || recentA != 0 {
		t.Errorf("CountRecentRunsForPR acme = %d err=%v, want 0", recentA, err)
	}
	recentB, err := q.CountRecentRunsForPR(ctx, queries.CountRecentRunsForPRParams{OrgID: "beta", Column2: "app", Column3: 3, Column4: "c1", Column5: cutoff})
	if err != nil || recentB != 1 {
		t.Errorf("CountRecentRunsForPR beta = %d err=%v, want 1", recentB, err)
	}
	sumA, err := q.SumRecentRunCostForCheck(ctx, queries.SumRecentRunCostForCheckParams{OrgID: "acme", Column2: "c1", Column3: cutoff})
	if err != nil || sumA != 0 {
		t.Errorf("SumRecentRunCostForCheck acme = %d err=%v, want 0", sumA, err)
	}
	sumB, err := q.SumRecentRunCostForCheck(ctx, queries.SumRecentRunCostForCheckParams{OrgID: "beta", Column2: "c1", Column3: cutoff})
	if err != nil || sumB != 700 {
		t.Errorf("SumRecentRunCostForCheck beta = %d err=%v, want 700", sumB, err)
	}
}

func TestS_235_5_StoreMirrorStateOrgScoped(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	mirror := db.PoolAs(t, store.RoleMirror)
	q := queries.New(mirror)
	at := s235Base

	for _, org := range []string{"acme", "beta"} {
		if err := q.EnsureMirrorState(ctx, org); err != nil {
			t.Fatalf("EnsureMirrorState %s: %v", org, err)
		}
	}
	stateA, err := q.GetMirrorState(ctx, "acme")
	if err != nil || stateA.OrgID != "acme" || stateA.LastSeq != 0 || len(stateA.LastHash) != 32 {
		t.Errorf("GetMirrorState acme initial = %+v err=%v", stateA, err)
	}
	stateB, err := q.GetMirrorState(ctx, "beta")
	if err != nil || stateB.OrgID != "beta" || stateB.LastSeq != 0 {
		t.Errorf("GetMirrorState beta initial = %+v err=%v", stateB, err)
	}

	newHash := bytes.Repeat([]byte{0x77}, 32)
	if n, err := q.AdvanceMirrorState(ctx, queries.AdvanceMirrorStateParams{
		OrgID: "acme", LastSeq: 2, LastHash: newHash,
		LastManifestKey: pgtype.Text{String: "m/acme", Valid: true},
		LastAnchorKey:   pgtype.Text{String: "a/acme", Valid: true},
		LastSuccessAt:   pgtype.Timestamptz{Time: at, Valid: true},
		LastSeq_2:       0,
	}); err != nil || n != 1 {
		t.Fatalf("AdvanceMirrorState acme = %d err=%v", n, err)
	}
	stateA, err = q.GetMirrorState(ctx, "acme")
	if err != nil || stateA.LastSeq != 2 || !bytes.Equal(stateA.LastHash, newHash) || stateA.LastManifestKey.String != "m/acme" {
		t.Errorf("GetMirrorState acme advanced = %+v err=%v", stateA, err)
	}
	stateB, err = q.GetMirrorState(ctx, "beta")
	if err != nil || stateB.LastSeq != 0 || bytes.Equal(stateB.LastHash, newHash) {
		t.Errorf("acme advance affected beta: %+v err=%v", stateB, err)
	}
	if n, err := q.AdvanceMirrorState(ctx, queries.AdvanceMirrorStateParams{
		OrgID: "beta", LastSeq: 1, LastHash: newHash, LastSeq_2: 2,
	}); err != nil || n != 0 {
		t.Errorf("AdvanceMirrorState beta with wrong CAS seq = %d err=%v, want 0", n, err)
	}

	if err := q.RecordMirrorFailure(ctx, queries.RecordMirrorFailureParams{
		OrgID: "beta", LastAttemptAt: pgtype.Timestamptz{Time: at.Add(time.Minute), Valid: true},
		LastError: pgtype.Text{String: "mirror_behind", Valid: true},
	}); err != nil {
		t.Fatalf("RecordMirrorFailure beta: %v", err)
	}
	stateA, err = q.GetMirrorState(ctx, "acme")
	if err != nil || stateA.ConsecutiveFailures != 0 || stateA.LastError.Valid {
		t.Errorf("RecordMirrorFailure beta affected acme: %+v err=%v", stateA, err)
	}
	stateB, err = q.GetMirrorState(ctx, "beta")
	if err != nil || stateB.ConsecutiveFailures != 1 || stateB.LastError.String != "mirror_behind" {
		t.Errorf("GetMirrorState beta failure = %+v err=%v", stateB, err)
	}
	if n, err := q.MarkMirrorHealthy(ctx, queries.MarkMirrorHealthyParams{
		OrgID: "acme", LastSuccessAt: pgtype.Timestamptz{Time: at.Add(2 * time.Minute), Valid: true},
	}); err != nil || n != 1 {
		t.Fatalf("MarkMirrorHealthy acme = %d err=%v", n, err)
	}
	stateB, err = q.GetMirrorState(ctx, "beta")
	if err != nil || stateB.ConsecutiveFailures != 1 || stateB.LastError.String != "mirror_behind" {
		t.Errorf("MarkMirrorHealthy acme affected beta: %+v err=%v", stateB, err)
	}
	stateA, err = q.GetMirrorState(ctx, "acme")
	if err != nil || stateA.ConsecutiveFailures != 0 || stateA.LastError.Valid || !stateA.LastSuccessAt.Valid {
		t.Errorf("GetMirrorState acme healthy = %+v err=%v", stateA, err)
	}
}
