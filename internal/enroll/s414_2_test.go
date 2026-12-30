package enroll_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
)

// s414State is everything a registration can leave behind.
type s414State struct {
	Credentials, Events, Policies, UsedInvites, UsedChallenges int
}

func (w *enrollWorld) s414State() s414State {
	w.t.Helper()
	var st s414State
	if err := w.admin.QueryRow(w.ctx, `
		SELECT (SELECT count(*) FROM public.credentials),
		       (SELECT count(*) FROM public.events),
		       (SELECT count(*) FROM public.policy_versions),
		       (SELECT count(*) FROM public.enroll_invites WHERE consumed_at IS NOT NULL),
		       (SELECT count(*) FROM public.enroll_challenges WHERE consumed_at IS NOT NULL)`).
		Scan(&st.Credentials, &st.Events, &st.Policies, &st.UsedInvites, &st.UsedChallenges); err != nil {
		w.t.Fatalf("read registration state: %v", err)
	}
	return st
}

func (w *enrollWorld) s414Exec(sql string) {
	w.t.Helper()
	if _, err := w.admin.Exec(w.ctx, sql); err != nil {
		w.t.Fatal(err)
	}
}

// The link flow fails after the shared registration step has appended the key:
// nothing remains, and the same link and challenge still work afterwards.
func TestS_414_2_LinkFlowFailureLeavesNothing(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
		t.Fatalf("linkPerson: %v", err)
	}
	input := w.registerInputForInvite(res.InviteURL, newAuthenticator(t, false))
	before := w.s414State()

	// The trigger checks that the key is there, so the failure is known to
	// come after the shared step.
	w.s414Exec(`CREATE FUNCTION public.s414_fail() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
		BEGIN
			RAISE EXCEPTION 's414 keys=%', (SELECT count(*) FROM public.credentials);
		END $$`)
	w.s414Exec(`CREATE TRIGGER s414_fail BEFORE UPDATE OF consumed_at ON public.enroll_invites
		FOR EACH ROW EXECUTE FUNCTION public.s414_fail()`)
	_, err := w.svc.FinishEnroll(w.ctx, input)
	var pgErr interface{ SQLState() string }
	if !errors.As(err, &pgErr) || pgErr.SQLState() != "P0001" || !strings.Contains(err.Error(), "s414 keys=1") {
		t.Fatalf("FinishEnroll = %v, want the injected failure with one key in the transaction", err)
	}
	if got := w.s414State(); got != before {
		t.Errorf("state after the failed registration = %+v, want %+v", got, before)
	}

	w.s414Exec(`DROP TRIGGER s414_fail ON public.enroll_invites`)
	if _, err := w.svc.FinishEnroll(w.ctx, input); err != nil {
		t.Fatalf("FinishEnroll after the failure: %v", err)
	}
	got := w.s414State()
	if got.Credentials != before.Credentials+1 || got.UsedInvites != before.UsedInvites+1 || got.UsedChallenges != before.UsedChallenges+1 {
		t.Errorf("state after the retry = %+v, want one key, invite and challenge more than %+v", got, before)
	}
}

// A caller that owns the transaction gets the current rules applied to a later
// key, and leaves nothing when its transaction fails.
func TestS_414_2_CallerTransactionFailureLeavesNothing(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
		t.Fatalf("linkPerson: %v", err)
	}
	if _, err := w.registerKey(res.InviteURL, newAuthenticator(t, false)); err != nil {
		t.Fatalf("registerKey: %v", err)
	}
	before := w.s414State()

	challenge := []byte("01234567890123456789012345678901")
	reg, err := newAuthenticator(t, false).MakeCredential(w.rpID, w.origin, challenge, []byte(res.PersonID))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	input := enroll.RegisterInput{
		CredentialID:      b64(reg.CredentialID),
		ClientDataJSON:    b64(reg.ClientDataJSON),
		AttestationObject: b64(reg.AttestationObject),
	}
	errLater := errors.New("a later step fails")
	err = pgx.BeginFunc(w.ctx, w.app, func(tx pgx.Tx) error {
		if _, err := tx.Exec(w.ctx, `SELECT seq FROM public.mc_lock_head($1::text)`, testOrg); err != nil {
			return err
		}
		usableAfter, first, err := w.svc.RegisterInTx(w.ctx, tx, testOrg, res.PersonID, testLogin, challenge, input)
		if err != nil {
			return err
		}
		if want := w.clock.Now().Unix() + engine.DefaultEnrollmentDelaySeconds; first || usableAfter != want {
			t.Errorf("later key: usable_after = %d first = %v, want %d false", usableAfter, first, want)
		}
		var n int
		if err := tx.QueryRow(w.ctx, `SELECT count(*) FROM public.credentials`).Scan(&n); err != nil {
			return err
		}
		if n != before.Credentials+1 {
			t.Errorf("keys inside the transaction = %d, want %d", n, before.Credentials+1)
		}
		return errLater
	})
	if !errors.Is(err, errLater) {
		t.Fatalf("caller transaction = %v, want the later failure", err)
	}
	if got := w.s414State(); got != before {
		t.Errorf("state after the failed transaction = %+v, want %+v", got, before)
	}
}
