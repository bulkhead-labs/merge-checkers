package play

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	unitCarol     = "per_11111111111111111111111111111111"
	testCredAlice = "cred-alice-0123456789"
	testCredCarol = "cred-carol-0123456789"
)

// ---- fake read API endpoints built from the event list ----

type fakePerson struct {
	id       string
	roles    []string
	addedAt  string
	login    string
	githubID float64
	linkedAt string
	linked   bool
	addedBy  string
	removed  bool
}

func fakePeople(evs []apigen.EventRecord, openInvites map[string]time.Time) apigen.PersonList {
	people := map[string]*fakePerson{}
	var order []string
	proposals := map[string]map[string]any{}
	applied := map[string]string{} // proposal id -> person id
	for _, ev := range evs {
		payload := ev.Payload
		switch ev.Type {
		case "proposal.created":
			id := payloadString(ev, "proposal_id")
			if id == "" {
				id = ev.Subject
			}
			action, _ := payload["action"].(map[string]any)
			if id != "" && action != nil {
				proposals[id] = action
			}
		case "proposal.applied":
			pid := payloadString(ev, "person_id")
			id := payloadString(ev, "proposal_id")
			if id == "" {
				id = ev.Subject
			}
			if pid != "" && id != "" {
				applied[id] = pid
			}
		case "person.added":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if pid == "" {
				continue
			}
			p := people[pid]
			if p == nil {
				p = &fakePerson{id: pid}
				people[pid] = p
				order = append(order, pid)
			}
			p.addedAt = ev.At
			p.roles = nil
			if raw, ok := payload["roles"].([]any); ok {
				for _, item := range raw {
					if s, _ := item.(string); s != "" {
						p.roles = append(p.roles, s)
					}
				}
			}
		case "person.github_linked":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if pid == "" {
				continue
			}
			p := people[pid]
			if p == nil {
				p = &fakePerson{id: pid}
				people[pid] = p
				order = append(order, pid)
			}
			p.linked = true
			p.login = payloadString(ev, "github_login")
			if id, ok := payload["github_id"].(float64); ok {
				p.githubID = id
			}
			p.linkedAt = ev.At
			p.addedBy = ""
		case "person.roles_set":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if p := people[pid]; p != nil {
				p.roles = nil
				if raw, ok := payload["roles"].([]any); ok {
					for _, item := range raw {
						if s, _ := item.(string); s != "" {
							p.roles = append(p.roles, s)
						}
					}
				}
			}
		case "person.removed":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if p := people[pid]; p != nil {
				p.removed = true
			}
		}
	}
	for proposalID, pid := range applied {
		p := people[pid]
		if p == nil || p.linked || p.login != "" {
			continue
		}
		if action := proposals[proposalID]; action != nil && action["action"] == "person.add" {
			p.login, _ = action["github_login"].(string)
			p.addedBy = proposalID
		}
	}
	list := apigen.PersonList{Items: []apigen.PersonEntry{}}
	for _, pid := range order {
		p := people[pid]
		if p.removed {
			continue
		}
		entry := apigen.PersonEntry{
			PersonId:   pid,
			Roles:      append([]string(nil), p.roles...),
			LinkStatus: apigen.AwaitingLink,
		}
		if entry.Roles == nil {
			entry.Roles = []string{}
		}
		if at, err := time.Parse(time.RFC3339Nano, p.addedAt); err == nil {
			entry.AddedAt = at.UTC()
		}
		if p.linked {
			entry.GithubLogin = p.login
			entry.LinkStatus = apigen.Linked
			id := int64(p.githubID)
			entry.GithubId = &id
			if at, err := time.Parse(time.RFC3339Nano, p.linkedAt); err == nil {
				t := at.UTC()
				entry.LinkedAt = &t
			}
		} else {
			entry.GithubLogin = p.login
			if p.addedBy != "" {
				id := p.addedBy
				entry.AddedByProposalId = &id
			}
		}
		if expires, ok := openInvites[pid]; ok {
			t := expires.UTC()
			entry.OpenInviteExpiresAt = &t
		}
		list.Items = append(list.Items, entry)
	}
	return list
}

func fakeKeys(evs []apigen.EventRecord) apigen.KeyList {
	logins := map[string]string{}
	type keyState struct {
		summary apigen.CredentialSummary
		order   int
	}
	keys := map[string]*keyState{}
	var order []string
	for _, ev := range evs {
		payload := ev.Payload
		switch ev.Type {
		case "person.github_linked":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if pid != "" {
				logins[pid] = payloadString(ev, "github_login")
			}
		case "credential.enrolled":
			credID := payloadString(ev, "credential_id")
			if credID == "" {
				credID = ev.Subject
			}
			pid := payloadString(ev, "person_id")
			if credID == "" || pid == "" {
				continue
			}
			var usable int64
			if v, ok := payload["usable_after"].(float64); ok {
				usable = int64(v)
			}
			backup, _ := payload["backup_eligible"].(bool)
			aaguid := payloadString(ev, "aaguid")
			ks := &keyState{summary: apigen.CredentialSummary{
				CredentialId:   credID,
				Person:         apigen.PersonSummary{PersonId: pid, GithubLogin: logins[pid]},
				Algorithm:      apigen.ES256,
				Aaguid:         aaguid,
				BackupEligible: backup,
				UsableAfter:    time.Unix(usable, 0).UTC(),
				Status:         apigen.Active,
			}}
			if at, err := time.Parse(time.RFC3339Nano, ev.At); err == nil {
				ks.summary.EnrolledAt = at.UTC()
			}
			if keys[credID] == nil {
				order = append(order, credID)
			}
			keys[credID] = ks
		case "credential.revoked":
			credID := payloadString(ev, "credential_id")
			if credID == "" {
				credID = ev.Subject
			}
			if ks := keys[credID]; ks != nil {
				ks.summary.Status = apigen.Revoked
				at := ev.At
				ks.summary.RevokedAt = &at
			}
		}
	}
	list := apigen.KeyList{Items: make([]apigen.CredentialSummary, 0, len(order))}
	for _, credID := range order {
		ks := keys[credID]
		ks.summary.Person.GithubLogin = logins[ks.summary.Person.PersonId]
		list.Items = append(list.Items, ks.summary)
	}
	return list
}

func fakePolicyView(evs []apigen.EventRecord) (apigen.PolicyView, bool) {
	ev, policy, ok := latestVerifiedPolicy(evs)
	if !ok {
		return apigen.PolicyView{}, false
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return apigen.PolicyView{}, false
	}
	var doc apigen.PolicyDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return apigen.PolicyView{}, false
	}
	return apigen.PolicyView{Policy: doc, PolicyHash: ev.Subject, PolicySeq: ev.Seq}, true
}

// ---- event log helpers ----

type eventLog struct {
	feed *testFeed
	next int64
}

func newEventLog(feed *testFeed) *eventLog { return &eventLog{feed: feed, next: 1} }

func (l *eventLog) emit(typ, subject string, payload map[string]any) int64 {
	ev := apigen.EventRecord{Seq: l.next, Type: typ, Subject: subject, Payload: payload}
	l.next++
	l.feed.add(ev)
	return ev.Seq
}

func (l *eventLog) policy(p engine.Policy) int64 {
	return l.emit("policy.version", engine.HashPolicy(p), map[string]any{"policy": p})
}

func (l *eventLog) personAdded(personID string, roles []string) int64 {
	return l.emit("person.added", personID, map[string]any{"person_id": personID, "roles": roles})
}

func (l *eventLog) personLinked(personID, login string) int64 {
	return l.emit("person.github_linked", personID, map[string]any{"person_id": personID, "github_login": login, "github_id": float64(1)})
}

func (l *eventLog) credentialEnrolled(credID, personID, aaguid string, backupEligible bool, usableAfter time.Time) int64 {
	ev := apigen.EventRecord{
		Seq: l.next, Type: "credential.enrolled", Subject: credID,
		At: usableAfter.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
		Payload: map[string]any{
			"credential_id": credID, "person_id": personID, "alg": float64(-7),
			"public_key": "AQID", "aaguid": aaguid, "backup_eligible": backupEligible,
			"usable_after": float64(usableAfter.Unix()),
		},
	}
	l.next++
	l.feed.add(ev)
	return ev.Seq
}

func (l *eventLog) credentialRevoked(credID string) int64 {
	return l.emit("credential.revoked", credID, map[string]any{"credential_id": credID})
}

// addCarolsApprovedPersonAdd writes the applied person.add events for carol
// waiting to accept an invite.
func (l *eventLog) addCarolsApprovedPersonAdd(proposalID string) {
	l.emit("proposal.created", proposalID, map[string]any{
		"proposal_id": proposalID,
		"action": map[string]any{
			"action": "person.add", "org": Org, "github_login": SecondReviewerLogin,
			"roles": []any{"member"}, "first_key": true,
		},
	})
	l.emit("proposal.applied", proposalID, map[string]any{"proposal_id": proposalID, "person_id": unitCarol})
	l.personAdded(unitCarol, []string{"member"})
}

func testAIPolicy(base engine.Policy) engine.Policy {
	ai, err := BuildAICheckPolicy(base, unitModelBase)
	if err != nil {
		panic(err)
	}
	return ai
}

func pr4Policy(approvers ...string) engine.Policy {
	base := starterPolicyWithRepos([]string{Org + "/" + Repo})
	base.Release.Approvers = approvers
	return testAIPolicy(base)
}

// ---- carolStatus tests ----

type carolTest struct {
	t     *testing.T
	ctx   context.Context
	feed  *testFeed
	app   *fakeStageApp
	r     *runner
	out   *syncBuffer
	state *State
	log   *eventLog
}

func newCarolTest(t *testing.T, ctx context.Context) *carolTest {
	t.Helper()
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	state := &State{
		V: StateVersion, Stage: StagePR3Settled, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: strings.Repeat("b", 40), RulesetID: 1,
	}
	r, out := newStageRunner(t, ctx, t.TempDir(), feed, app, nil, state)
	return &carolTest{t: t, ctx: ctx, feed: feed, app: app, r: r, out: out, state: state, log: newEventLog(feed)}
}

func (c *carolTest) sync() {
	c.t.Helper()
	waitFeedEvents(c.t, c.feed, c.r.stream, int(c.log.next-1))
}

func (c *carolTest) status() carolState {
	c.t.Helper()
	st, err := c.r.carolStatus(c.ctx)
	if err != nil {
		c.t.Fatalf("carolStatus: %v", err)
	}
	return st
}

// S-260-12: one row per Carol status, alice's key is not Carol's, a revoked
// key does not count, and a waiting key becomes usable with no new event.
func TestS_321_1_CarolStatusRows(t *testing.T) {
	t.Run("not on the gate", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		p := pr4Policy(unitAlice, unitCarol)
		c.log.policy(p)
		c.log.personAdded(unitAlice, []string{"admin"})
		c.log.personLinked(unitAlice, OwnerLogin)
		c.log.credentialEnrolled(testCredAlice, unitAlice, "aaguid-alice", false, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNotOnGate || !strings.Contains(st.line, "not on the gate") {
			t.Fatalf("status = %+v, want not on the gate", st)
		}
	})

	t.Run("added, link open", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.addCarolsApprovedPersonAdd("prp_carol_add")
		c.app.setOpenInvite(unitCarol, time.Now().Add(15*time.Minute))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusLinkOpen || !strings.Contains(st.line, "second browser profile") {
			t.Fatalf("status = %+v, want link open", st)
		}
	})

	t.Run("no open link", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.addCarolsApprovedPersonAdd("prp_carol_add")
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoOpenLink || !strings.Contains(st.line, "Next: alice makes a new invite link in People") {
			t.Fatalf("status = %+v, want no open link", st)
		}
	})

	t.Run("linked with no active key", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKey || !strings.Contains(st.line, "no active key") {
			t.Fatalf("status = %+v, want no active key", st)
		}
	})

	t.Run("revoked key does not count", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.log.credentialRevoked(testCredCarol)
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKey {
			t.Fatalf("status = %+v, want no active key for a revoked key", st)
		}
	})

	t.Run("key waiting", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(time.Hour))
		c.sync()
		st := c.status()
		if st.ready || !strings.HasPrefix(st.key, carolStatusKeyWaiting) || !strings.Contains(st.line, "starts working at") {
			t.Fatalf("status = %+v, want waiting key", st)
		}
	})

	t.Run("key type refused by the rules", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		base := starterPolicyWithRepos([]string{Org + "/" + Repo})
		base.Release.Approvers = []string{unitAlice, unitCarol}
		base.Release.AllowSyncedPasskeys = false
		c.log.policy(testAIPolicy(base))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", true, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusKeyRefused || !strings.Contains(st.line, "refuse carol's key type") {
			t.Fatalf("status = %+v, want refused key type", st)
		}
	})

	t.Run("usable key, not on the list", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNotOnList || !strings.Contains(st.line, "carol has a key") || !strings.Contains(st.line, "not on the release list") {
			t.Fatalf("status = %+v, want usable key not on the list", st)
		}
	})

	t.Run("alice's key is not carol's", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitAlice, []string{"admin"})
		c.log.personLinked(unitAlice, OwnerLogin)
		c.log.credentialEnrolled(testCredAlice, unitAlice, "aaguid-alice", false, time.Now().Add(-time.Hour))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKey {
			t.Fatalf("status = %+v, alice's key must not count for carol", st)
		}
	})

	t.Run("ready", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		p := pr4Policy(unitAlice, unitCarol)
		seq := c.log.policy(p)
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if !st.ready || st.key != carolStatusReady || !strings.Contains(st.line, "carol can release") {
			t.Fatalf("status = %+v, want ready", st)
		}
		if st.policyHash != engine.HashPolicy(p) || st.policySeq != seq {
			t.Errorf("policy hash/seq = %q/%d, want %q/%d", st.policyHash, st.policySeq, engine.HashPolicy(p), seq)
		}
	})

	t.Run("waiting key becomes usable with no new event", func(t *testing.T) {
		ctx := testCtx(t)
		c := newCarolTest(t, ctx)
		p := pr4Policy(unitAlice, unitCarol)
		seq := c.log.policy(p)
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(2*time.Second))
		c.sync()
		c.state.Stage = StagePR3Settled
		eventsBefore := len(c.r.stream.Snapshot())
		done := make(chan error, 1)
		go func() { done <- c.r.runStage(ctx, StagePR3Settled) }()
		waitOutput(t, c.out, done, "starts working at")
		waitOutput(t, c.out, done, "carol can release")
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitCarol: %v\n%s", err, c.out.String())
		}
		if c.state.Stage != StageCarolReady || c.state.PolicyHash != engine.HashPolicy(p) {
			t.Errorf("state = %+v, want carol_ready with policy %s", c.state, engine.HashPolicy(p))
		}
		if c.state.Stage != StageCarolReady || c.state.PolicyHash != engine.HashPolicy(p) {
			t.Errorf("saved state mismatch")
		}
		if got := len(c.r.stream.Snapshot()); got != eventsBefore {
			t.Errorf("stream events = %d, want unchanged %d (no new event)", got, eventsBefore)
		}
		if n := strings.Count(c.out.String(), "starts working at"); n != 1 {
			t.Errorf("waiting line printed %d times, want 1\n%s", n, c.out.String())
		}
		saved, err := LoadState(c.r.opts.Stack.Dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if saved.Stage != StageCarolReady || saved.PolicyHash != engine.HashPolicy(p) {
			t.Errorf("saved state = %+v", saved)
		}
		if seq <= 0 {
			t.Errorf("policy seq = %d", seq)
		}
	})
}

// ---- stage fixtures ----

type s321Env struct {
	t     *testing.T
	ctx   context.Context
	w     *stageWorld
	feed  *testFeed
	app   *fakeStageApp
	r     *runner
	out   *syncBuffer
	state *State
	dir   string
	heads map[int]string
	log   *eventLog
}

func newS321Env(t *testing.T, ctx context.Context, stage string, prs int, policy engine.Policy) *s321Env {
	t.Helper()
	w := newStageWorld(t, ctx)
	heads := map[int]string{}
	for i := 1; i <= prs; i++ {
		heads[i] = w.pushPR(ctx, i)
	}
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	state := &State{
		V: StateVersion, Stage: stage, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: w.baseSHA, RulesetID: w.rulesetID,
		PolicyHash: engine.HashPolicy(policy), StarterHash: engine.HashPolicy(starterUnitPolicy()),
	}
	if prs >= 1 {
		state.PR1, state.PR1Head = 1, heads[1]
	}
	if prs >= 2 {
		state.PR2, state.PR2Head = 2, heads[2]
	}
	if prs >= 3 {
		state.PR3, state.PR3Head = 3, heads[3]
	}
	if prs >= 4 {
		state.PR4, state.PR4Head = 4, heads[4]
	}
	dir := t.TempDir()
	r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
	e := &s321Env{t: t, ctx: ctx, w: w, feed: feed, app: app, r: r, out: out, state: state, dir: dir, heads: heads, log: newEventLog(feed)}
	e.log.policy(policy)
	e.log.personAdded(unitAlice, []string{"admin"})
	e.log.personLinked(unitAlice, OwnerLogin)
	e.log.credentialEnrolled(testCredAlice, unitAlice, "aaguid-alice", false, time.Now().Add(-time.Hour))
	e.log.personAdded(unitCarol, []string{"member"})
	e.log.personLinked(unitCarol, SecondReviewerLogin)
	e.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
	waitFeedEvents(t, feed, r.stream, int(e.log.next-1))
	return e
}

func (e *s321Env) sync() {
	e.t.Helper()
	waitFeedEvents(e.t, e.feed, e.r.stream, int(e.log.next-1))
}

func (e *s321Env) start(ctx context.Context) <-chan error {
	stage := e.state.Stage
	done := make(chan error, 1)
	go func() { done <- e.r.runStage(ctx, stage) }()
	return done
}

func (e *s321Env) judge(ctx context.Context, policy engine.Policy, id, outcome string, passes bool, checks map[string]string) {
	conclusion := "failure"
	if passes {
		conclusion = "success"
	}
	evs, next := testDecisionEvents(e.log.next, 4, e.state.PR4Head, e.w.baseSHA, engine.HashPolicy(policy), id, outcome, passes, conclusion, checks)
	e.log.next = next
	e.w.postCheckRun(ctx, e.state.PR4Head, conclusion, id)
	e.feed.add(evs...)
}

func (e *s321Env) setupHeldPR4(ctx context.Context, policy engine.Policy, id string) {
	e.t.Helper()
	e.judge(ctx, policy, id, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
	e.state.PR4DecisionID = id
	e.state.PR4HeldPolicyHash = engine.HashPolicy(policy)
	e.sync()
}

func (e *s321Env) release(credID, id string) {
	e.log.emit("release.recorded", id, map[string]any{
		"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(4),
			"head": e.state.PR4Head, "base": e.w.baseSHA, "decision": id,
		},
		"assertions": []any{map[string]any{"credential_id": credID}},
	})
}

func (e *s321Env) recordPass(ctx context.Context, id string) {
	e.log.emit("decision.recorded", id, map[string]any{"decision_id": id, "outcome": "held", "passes": true})
	e.log.emit("signer.settled", id, map[string]any{"decision_id": id, "conclusion": "success"})
	e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
}

func (e *s321Env) pass(ctx context.Context, id, credID string, released bool) {
	if released {
		e.release(credID, id)
	}
	e.recordPass(ctx, id)
}

func (e *s321Env) setPolicy(p engine.Policy) {
	e.log.policy(p)
}

func (e *s321Env) lagStream() {
	e.feed.mu.Lock()
	defer e.feed.mu.Unlock()
	e.feed.lag = streamLag
}

func (e *s321Env) mergePR4(ctx context.Context) string {
	e.t.Helper()
	status, sha, body, err := e.w.bob.MergePR(ctx, Org, Repo, 4)
	if err != nil || status != 200 || sha == "" {
		e.t.Fatalf("merge PR #4 = %d %q %q, %v", status, sha, body, err)
	}
	return sha
}

func (e *s321Env) wantPR4Merged(err error, lines ...string) {
	e.t.Helper()
	if err != nil {
		e.t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	if e.state.Stage != StagePR4Merged || e.state.PR4MergeSHA == "" {
		e.t.Fatalf("state = %+v, want pr4_merged with merge sha", e.state)
	}
	for _, want := range lines {
		if !strings.Contains(e.out.String(), want) {
			e.t.Errorf("output missing %q:\n%s", want, e.out.String())
		}
	}
}

func step11Line(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Step 11 complete:") {
			return line
		}
	}
	return ""
}

// S-260-3: resume at each new stage repeats no push, PR or merge, including a
// stop after the push, after opening PR #4, and after the merge but before the
// save; a saved #323 pr3_settled file continues at step 10.
func TestS_321_2_ResumeAtNewStagesRepeatsNothing(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	hash := engine.HashPolicy(policy)
	id := strings.Repeat("a", 64)

	t.Run("carol_ready after the push reuses the branch", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StageCarolReady, 3, policy)
		pr := storefrontPR(4)
		head, err := e.w.bobGit.Push(ctx, Org, Repo, pr.Branch, pr.Files, pr.Commit)
		if err != nil {
			t.Fatalf("push PR #4 branch: %v", err)
		}
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 || e.state.PR4Head != head {
			t.Errorf("state = %+v, want pr4_opened at %s", e.state, head)
		}
		e.w.assertPRCount(ctx, 4)
		if got, err := e.w.bob.GetBranchSHA(ctx, Org, Repo, pr.Branch); err != nil || got != head {
			t.Errorf("branch = %s (%v), want unchanged %s", got, err, head)
		}
	})

	t.Run("carol_ready after opening PR #4 does not open it again", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StageCarolReady, 3, policy)
		head := e.w.pushPR(ctx, 4)
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 || e.state.PR4Head != head {
			t.Errorf("state = %+v, want pr4_opened at %s", e.state, head)
		}
		if strings.Contains(e.out.String(), "opened PR #4") {
			t.Errorf("resumed run claimed to open PR #4 again:\n%s", e.out.String())
		}
	})

	t.Run("pr4_opened waits for the decision only", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		attempts := len(e.w.github.mergeAttempts())
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4DecisionID != id || e.state.PR4HeldPolicyHash != hash {
			t.Errorf("state = %+v, want pr4_settled with decision %s", e.state, id)
		}
		if got := len(e.w.github.mergeAttempts()); got != attempts {
			t.Errorf("merge attempts = %d, want unchanged %d", got, attempts)
		}
		e.w.assertPRCount(ctx, 4)
		if strings.Contains(e.out.String(), "opened PR #4") || strings.Contains(e.out.String(), "Pushed ") {
			t.Errorf("resumed run repeated PR work:\n%s", e.out.String())
		}
	})

	t.Run("pr4_settled after the merge before the save does not merge again", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		wantSHA := e.mergePR4(ctx)
		attempts := len(e.w.github.mergeAttempts())
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "PR #4 was already merged", "Step 11 complete: PR #4 was released by carol and merged")
		if e.state.PR4MergeSHA != wantSHA {
			t.Errorf("PR4MergeSHA = %s, want %s", e.state.PR4MergeSHA, wantSHA)
		}
		if got := len(e.w.github.mergeAttempts()); got != attempts {
			t.Errorf("merge attempts = %d, want unchanged %d", got, attempts)
		}
	})

	t.Run("pr4_merged does nothing", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Merged, 4, policy)
		if err := e.r.runStage(ctx, StagePR4Merged); err != nil {
			t.Fatalf("runStage: %v", err)
		}
		if e.state.Stage != StagePR4Merged {
			t.Errorf("stage = %q, want unchanged", e.state.Stage)
		}
	})

	t.Run("saved #323 pr3_settled file continues at step 10", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR3Settled, 3, policy)
		e.state.PR1MergeSHA = strings.Repeat("c", 40)
		e.state.PersonID = unitAlice
		if err := SaveState(e.dir, e.state); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		raw, err := os.ReadFile(StatePath(e.dir))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "pr4") {
			t.Errorf("saved pr3_settled state already has pr4 fields: %s", raw)
		}
		loaded, err := LoadState(e.dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		e.state = loaded
		e.r.state = loaded
		if err := e.r.runStage(ctx, StagePR3Settled); err != nil {
			t.Fatalf("stageAwaitCarol: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StageCarolReady || e.state.PolicyHash != hash {
			t.Errorf("state = %+v, want carol_ready with %s", e.state, hash)
		}
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("stageOpenPR #4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 || e.state.PR4Head == "" {
			t.Errorf("state = %+v, want pr4_opened", e.state)
		}
	})
}

// S-260-4: the next step was done before the start at each stage.
func TestS_321_3_NextStepDoneBeforeStart(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	policyNotAllowed := pr4Policy(unitAlice)
	hash := engine.HashPolicy(policy)
	id := strings.Repeat("b", 64)

	t.Run("carol enrolled but not allowed at pr3_settled waits", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR3Settled, 3, policyNotAllowed)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := e.start(runCtx)
		waitOutput(t, e.out, done, "carol has a key")
		if !strings.Contains(e.out.String(), "not on the release list") {
			t.Errorf("output missing not-on-list line:\n%s", e.out.String())
		}
		wantRunning(t, e.out, done)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("runStage = %v, want canceled while waiting", err)
		}
		if e.state.Stage != StagePR3Settled {
			t.Errorf("stage = %q, want unchanged pr3_settled", e.state.Stage)
		}
	})

	t.Run("carol enrolled and allowed passes pr3_settled at once", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR3Settled, 3, policy)
		if err := e.r.runStage(ctx, StagePR3Settled); err != nil {
			t.Fatalf("stageAwaitCarol: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StageCarolReady || e.state.PolicyHash != hash {
			t.Errorf("state = %+v, want carol_ready with %s", e.state, hash)
		}
		if !strings.Contains(e.out.String(), "carol can release") {
			t.Errorf("output missing ready line:\n%s", e.out.String())
		}
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("stageOpenPR #4: %v\n%s", err, e.out.String())
		}
		e.w.assertPRCount(ctx, 4)
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 {
			t.Errorf("state = %+v, want pr4_opened", e.state)
		}
	})

	t.Run("PR #4 released at pr4_opened merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled {
			t.Errorf("stage = %q, want pr4_settled", e.state.Stage)
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
		e.w.assertPRCount(ctx, 4)
	})

	t.Run("PR #4 released at pr4_settled merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
		e.w.assertPRCount(ctx, 4)
		if strings.Contains(e.out.String(), "opened PR #4") || strings.Contains(e.out.String(), "Pushed ") {
			t.Errorf("resumed run repeated PR work:\n%s", e.out.String())
		}
	})

	t.Run("PR #4 merged at pr4_settled is found on GitHub", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		mergeSHA := e.mergePR4(ctx)
		attempts := len(e.w.github.mergeAttempts())
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "PR #4 was already merged", "Step 11 complete: PR #4 was released by carol and merged")
		if e.state.PR4MergeSHA != mergeSHA {
			t.Errorf("PR4MergeSHA = %s, want %s", e.state.PR4MergeSHA, mergeSHA)
		}
		if got := len(e.w.github.mergeAttempts()); got != attempts {
			t.Errorf("merge attempts = %d, want unchanged %d", got, attempts)
		}
	})
}

// S-260-8 / rules changes while PR #4 waits: A -> B -> A then released merges
// as released; rules that approve it merge without a release; two people
// required waits for both; carol removed from the list prints her status and
// the run continues.
func TestS_321_4_PR4RulesChanges(t *testing.T) {
	t.Run("A to B to A then released merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		hashA := engine.HashPolicy(policyA)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.RequestTTLSeconds = 7200
		if engine.HashPolicy(policyB) == hashA {
			t.Fatal("policy A and B hashes are equal")
		}
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.setPolicy(policyA)
		e.pass(ctx, idA, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("rules that approve PR #4 merge it without a release", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.RequestTTLSeconds = 7200
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "approved", true, map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"})
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil,
			"PR #4 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release.",
			"Step 11 complete: PR #4 was merged without a release")
	})

	t.Run("a passing held decision without a release under changed rules stops", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.RequestTTLSeconds = 7200
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		// One person's release made a held decision pass without the gate
		// approving it; a merge must still be refused as a bypass.
		e.judge(ctx, policyB, idB, "held", true, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		err := <-done
		if err == nil || !strings.Contains(err.Error(), "merge of PR #4 was accepted but no release.recorded event appeared") ||
			!strings.Contains(err.Error(), "the gate did not approve it") {
			t.Fatalf("runStage = %v, want a loud not-approved failure\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
			t.Errorf("state advanced on a held decision without a release: %+v", e.state)
		}
	})

	t.Run("two people required waits for both", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.Required = 2
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		readsBefore := len(e.app.prReadTimes())
		e.release(testCredAlice, idB)
		waitForCondition(t, "the runner to ask the gate after the first release", func() bool {
			return len(e.app.prReadTimes()) > readsBefore
		})
		wantRunning(t, e.out, done)
		if n := len(e.w.github.mergeAttempts()); n != 0 {
			t.Errorf("merge attempts with one of two people = %d, want 0", n)
		}
		e.release(testCredCarol, idB)
		e.recordPass(ctx, idB)
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil)
		line := step11Line(e.out.String())
		if !strings.Contains(line, "alice") || !strings.Contains(line, "carol") {
			t.Errorf("Step 11 line %q does not name both signers", line)
		}
	})

	t.Run("carol removed from the release list prints her status and continues", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyC := pr4Policy(unitAlice)
		idA := strings.Repeat("a", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := e.start(runCtx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyC)
		waitOutput(t, e.out, done, "not on the release list")
		if !strings.Contains(e.out.String(), "carol has a key") {
			t.Errorf("output missing carol's status line:\n%s", e.out.String())
		}
		wantRunning(t, e.out, done)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("runStage = %v, want canceled while waiting", err)
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
			t.Errorf("state advanced while carol could not release: %+v", e.state)
		}
	})
}

// PR #4 released before mc play expects it, and while it looks up the check
// run.
func TestS_321_5_PR4ReleasedEarly(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("c", 64)

	t.Run("released at pr4_opened is followed to the merge", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled {
			t.Fatalf("stage = %q, want pr4_settled", e.state.Stage)
		}
		if !strings.Contains(e.out.String(), "settled differently from the demo script") {
			t.Errorf("output did not report the off-script decision:\n%s", e.out.String())
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released while mc play looks up the check run is followed", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		// GitHub already shows the success run while the gate still says held.
		e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.pass(ctx, id, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled {
			t.Fatalf("stage = %q, want pr4_settled", e.state.Stage)
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})
}

// GitHub refuses the merge after the release (405): one line, state unchanged,
// and it merges when the gate records something new.
func TestS_321_6_MergeRefusedAfterPR4Release(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("d", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.pass(ctx, id, testCredCarol, true)
	e.sync()
	// Move PR #4's head after the success check run so GitHub refuses 405.
	pr4 := storefrontPR(4)
	files := map[string]string{}
	for k, v := range pr4.Files {
		files[k] = v + "\n# moved\n"
	}
	newHead, err := e.w.bobGit.Push(ctx, Org, Repo, pr4.Branch, files, "move head after check run")
	if err != nil {
		t.Fatalf("move PR #4 head: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := e.start(runCtx)
	waitOutput(t, e.out, done, "GitHub refused to merge PR #4 again (HTTP 405)")
	// A second refusal for the same decision prints nothing new.
	e.setPolicy(policy)
	waitForCondition(t, "a second merge attempt", func() bool {
		wantRunning(t, e.out, done)
		return len(e.w.github.mergeAttempts()) >= 2
	})
	if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
		t.Errorf("state advanced on refused merges: %+v", e.state)
	}
	// Post the passing run on the new head and record a new event so the
	// runner tries the merge again and it succeeds.
	e.w.postCheckRun(ctx, newHead, "success", id)
	e.setPolicy(policy)
	if err := <-done; err != nil {
		t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	if got := strings.Count(e.out.String(), "GitHub refused to merge PR #4 again (HTTP 405)"); got != 1 {
		t.Errorf("405 refusal lines = %d, want 1\n%s", got, e.out.String())
	}
}

// Stream lag: a real release is never called missing, and a merge without a
// release under the held policy still stops.
func TestS_321_7_StreamLagNeverHidesPR4Release(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("e", 64)

	t.Run("released at pr4_opened with a slow stream merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.pass(ctx, id, testCredCarol, true)
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released at pr4_settled with a slow stream merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.pass(ctx, id, testCredCarol, true)
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released while waiting with a slow stream merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.pass(ctx, id, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released during check-run lookup with a slow stream is followed", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.pass(ctx, id, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("completion phrase names a release the stream has not delivered yet", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Merged, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.pass(ctx, id, testCredCarol, true)
		got, err := e.r.prPhrase(ctx, 4, true)
		if err != nil {
			t.Fatalf("prPhrase: %v", err)
		}
		if got != "PR #4 is released by a person" {
			t.Errorf("prPhrase = %q, want the release once the stream catches up", got)
		}
	})

	t.Run("a merge with no release under the held policy still stops", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.recordPass(ctx, id)
		err := e.r.runStage(ctx, StagePR4Settled)
		if err == nil || !strings.Contains(err.Error(), "merge of PR #4 was accepted but no release.recorded event appeared") ||
			!strings.Contains(err.Error(), "rules never changed from the policy that held PR #4") {
			t.Fatalf("runStage = %v, want a loud held-policy no-release failure\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
			t.Errorf("state advanced on a merge without release: %+v", e.state)
		}
	})
}

// Alice releases PR #4: the Step 11 line names alice.
func TestS_321_8_AliceReleasesPR4NamesAlice(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("f", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.pass(ctx, id, testCredAlice, true)
	e.sync()
	if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
		t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	e.wantPR4Merged(nil)
	line := step11Line(e.out.String())
	if !strings.Contains(line, "alice") || !strings.Contains(line, "released by alice and merged") {
		t.Errorf("Step 11 line = %q, want alice named as the releaser", line)
	}
	if strings.Contains(line, "carol") {
		t.Errorf("Step 11 line = %q, must not name carol when alice released", line)
	}
}
