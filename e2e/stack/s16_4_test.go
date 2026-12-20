//go:build e2e

package stack

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
)

type sideBySideResult struct {
	name        string
	stackDir    string
	socketDir   string
	ghfakeDir   string
	appPort     string
	signerPort  string
	ghfakePort  string
	ciHead      string
	docsHead    string
	decisionIDs []string
	tokenID     string
	events      []apigen.EventRecord
	pssMiB      float64
	pssProcs    int
}

func TestS_16_4_TwoStacksSideBySideCleanUp(t *testing.T) {
	var (
		mu      sync.Mutex
		results [2]*sideBySideResult
	)
	t.Run("side-by-side", func(t *testing.T) {
		for i := 0; i < 2; i++ {
			i := i
			t.Run(fmt.Sprintf("stack-%d", i), func(t *testing.T) {
				t.Parallel()
				st := startM1Stack(t)
				fx := newFixture(t, st)
				sc := fx.runM1Scenario()

				requireSettledRecorded(t, sc.events, sc.ciDec, "held", "failure")
				requireSettledRecorded(t, sc.events, sc.docsDec, "approved", "success")
				mainBefore := fx.mainSHA(t)
				assertMergeRefused(t, fx, sc.ciPR, mainBefore)
				merged, resp, err := fx.mergePR(sc.docsPR)
				if err != nil || resp == nil || resp.StatusCode != 200 || merged == nil || !merged.GetMerged() {
					t.Fatalf("clean merge on side-by-side stack: merged=%v resp=%v err=%v", merged, resp, err)
				}
				sc.sse.Detach(t)
				events := sc.sse.Snapshot()

				sf := fx.sf
				report, err := devstack.MeasurePSS(sf.StackDir)
				if err != nil {
					t.Fatalf("MeasurePSS(%s): %v", sf.Name, err)
				}
				if report.PSSBytes == 0 || report.Processes == 0 {
					t.Errorf("stack %s memory report empty: %+v", sf.Name, report)
				}
				t.Logf("stack %s PSS = %.1f MiB across %d processes", sf.Name, report.MiB(), report.Processes)

				var tokenID string
				for _, ev := range events {
					if ev.Type == "api_token.issued" {
						tokenID = ev.Subject
					}
				}
				res := &sideBySideResult{
					name:        sf.Name,
					stackDir:    sf.StackDir,
					socketDir:   dsnHost(t, sf.DatabaseURL),
					ghfakeDir:   filepath.Join(sf.StackDir, "ghfake"),
					appPort:     urlPort(t, sf.App.URL),
					signerPort:  urlPort(t, sf.Signer.URL),
					ghfakePort:  urlPort(t, sf.Ghfake.APIURL),
					ciHead:      sc.ciHead,
					docsHead:    sc.docsHead,
					decisionIDs: []string{sc.ciDec, sc.docsDec},
					tokenID:     tokenID,
					events:      events,
					pssMiB:      report.MiB(),
					pssProcs:    report.Processes,
				}

				pids := stackPIDs(t, sf.StackDir)
				st.Stop()
				if _, err := os.Stat(sf.StackDir); !os.IsNotExist(err) {
					t.Errorf("stack dir %s remains after stop: %v", sf.StackDir, err)
				}
				if _, err := os.Stat(res.socketDir); !os.IsNotExist(err) {
					t.Errorf("socket dir %s remains after stop: %v", res.socketDir, err)
				}
				assertNoPIDsSurvive(t, pids)

				mu.Lock()
				results[i] = res
				mu.Unlock()
			})
		}
	})

	a, b := results[0], results[1]
	if a == nil || b == nil {
		t.Fatal("one side-by-side subtest did not finish")
	}
	if a.stackDir == b.stackDir {
		t.Errorf("stack dirs equal: %s", a.stackDir)
	}
	if a.socketDir == b.socketDir {
		t.Errorf("database socket dirs equal: %s", a.socketDir)
	}
	if a.ghfakeDir == b.ghfakeDir {
		t.Errorf("ghfake state dirs equal: %s", a.ghfakeDir)
	}
	ports := map[string]string{}
	for _, res := range []*sideBySideResult{a, b} {
		for label, port := range map[string]string{
			res.name + " app":    res.appPort,
			res.name + " signer": res.signerPort,
			res.name + " ghfake": res.ghfakePort,
		} {
			if port == "" {
				t.Errorf("%s port is empty", label)
				continue
			}
			if prev, ok := ports[port]; ok {
				t.Errorf("%s and %s share port %s", prev, label, port)
			}
			ports[port] = label
		}
	}
	t.Logf("side-by-side PSS: %s=%.1f MiB/%d procs, %s=%.1f MiB/%d procs",
		a.name, a.pssMiB, a.pssProcs, b.name, b.pssMiB, b.pssProcs)

	// Neither stack's events contain the other's PR heads, decision ids or
	// token id. PR numbers start at 1 in both isolated fakes, so heads and
	// decision ids are the unique PR/decision identities crossed here.
	forbidden := func(other *sideBySideResult) []string {
		out := []string{other.ciHead, other.docsHead, other.tokenID}
		out = append(out, other.decisionIDs...)
		return out
	}
	for _, pair := range []struct {
		label string
		evs   []apigen.EventRecord
		other *sideBySideResult
	}{
		{"stack-0", a.events, b},
		{"stack-1", b.events, a},
	} {
		for _, ev := range pair.evs {
			data, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			text := string(data)
			for _, token := range forbidden(pair.other) {
				if token != "" && strings.Contains(text, token) {
					t.Errorf("%s events contain %s's identifier %s", pair.label, pair.other.name, token)
				}
			}
		}
	}
}
