package flow_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// A recorded failure proves that a check is failing only while its row verifies.
// Its text still says "failure" here, so only the hash tells.
func TestS386_SweepIgnoresAFailureWithAWrongHash(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, head, _ := e.docsPR("hash")
	d := e.passed(head)
	e.deny(0, d)
	e.waitCheck(head, "main", "failure", "Denied")
	e.idle()
	e.s187StopQueues()
	work := func(when string, want []string) {
		t.Helper()
		got, err := e.flowSvc.DeniedPRsWithWork(context.Background())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: PRs with work = %v, %v, want %v", when, got, err, want)
		}
	}
	work("settled", nil)
	e.damageLatest(facts.TypeSignerSettled, d.ID)
	work("wrong hash", []string{facts.DenySubject(d.Repo, d.PR)})
}
