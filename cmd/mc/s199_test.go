package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// TestS_199_1_RoleQueueConfigsPinLeaderAndWorkerRoles guards the role wiring:
// the worker never participates in River leader election and owns no periodic
// jobs, while serve remains leader-eligible and owns the periodic jobs.
func TestS_199_1_RoleQueueConfigsPinLeaderAndWorkerRoles(t *testing.T) {
	workerWorkers := river.NewWorkers()
	river.AddWorker(workerWorkers, &checkrun.RescueOnlyWorker{})
	wcfg := workerQueueConfig(workerWorkers)
	if !wcfg.LeaderElectionDisabled {
		t.Error("workerQueueConfig.LeaderElectionDisabled = false, want true (serve alone leads River)")
	}
	if len(wcfg.PeriodicJobs) != 0 {
		t.Errorf("workerQueueConfig.PeriodicJobs = %d, want 0 (River rejects periodic jobs when leader election is disabled; serve owns them)", len(wcfg.PeriodicJobs))
	}
	if len(wcfg.Queues) != 1 || wcfg.Queues[queue.QueueChecks].MaxWorkers != 4 {
		t.Errorf("workerQueueConfig.Queues = %+v, want only checks with MaxWorkers 4", wcfg.Queues)
	}
	if _, ok := wcfg.Queues[queue.QueueDecide]; ok {
		t.Error("workerQueueConfig polls the decide queue; the worker must not run serve jobs")
	}
	if wcfg.JobTimeout != checkrun.MaxModelJobTimeout || wcfg.RescueAfter != checkrun.WorkerRescueAfter {
		t.Errorf("workerQueueConfig timeouts = %s/%s, want %s/%s", wcfg.JobTimeout, wcfg.RescueAfter, checkrun.MaxModelJobTimeout, checkrun.WorkerRescueAfter)
	}

	periodic := []*river.PeriodicJob{proposalsSweepPeriodic()}
	scfg := serveQueueConfig(river.NewWorkers(), periodic)
	if scfg.LeaderElectionDisabled {
		t.Error("serveQueueConfig.LeaderElectionDisabled = true, want false (serve is River leader)")
	}
	if len(scfg.PeriodicJobs) != len(periodic) {
		t.Errorf("serveQueueConfig.PeriodicJobs = %d, want %d", len(scfg.PeriodicJobs), len(periodic))
	}
	if len(scfg.Queues) != 2 {
		t.Errorf("serveQueueConfig.Queues = %+v, want decide and settle", scfg.Queues)
	}
	for _, q := range []string{queue.QueueDecide, queue.QueueSettle} {
		if _, ok := scfg.Queues[q]; !ok {
			t.Errorf("serveQueueConfig.Queues missing %q", q)
		}
	}
	if _, ok := scfg.Queues[queue.QueueChecks]; ok {
		t.Error("serveQueueConfig polls the checks queue; serve must not work check.run jobs")
	}
}

// TestS_199_2_ServeRescuerHonorsCheckRunSevenMinuteTimeout drives the real
// serve queue config and worker registry through River's leader rescuer. A
// check.run job running 3m or 6m50s is ignored (not discarded as an unknown
// kind); jobs stuck past the 7-minute WorkerRescueAfter horizon are retried.
func TestS_199_2_ServeRescuerHonorsCheckRunSevenMinuteTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The rescue-only worker must never execute a check.
	rescue := &checkrun.RescueOnlyWorker{}
	if got := rescue.Timeout(&river.Job[flow.CheckRunArgs]{}); got != checkrun.WorkerRescueAfter {
		t.Errorf("RescueOnlyWorker.Timeout = %s, want %s", got, checkrun.WorkerRescueAfter)
	}
	if err := rescue.Work(ctx, &river.Job[flow.CheckRunArgs]{}); err == nil {
		t.Error("RescueOnlyWorker.Work succeeded, want refusal to run on serve")
	}

	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	admin := db.Pool(t)
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatalf("queue producer: %v", err)
	}
	flowSvc, err := flow.NewService(flow.Options{
		Pool:     app,
		Producer: producer,
		Log:      events.NewLog(),
	})
	if err != nil {
		t.Fatalf("flow.NewService: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	workers := serveWorkers(flowSvc, proposals.NewSweeper(app), nil, logger)
	client, err := queue.NewClient(app, serveQueueConfig(workers, nil))
	if err != nil {
		t.Fatalf("serve queue client: %v", err)
	}

	type stuckJob struct {
		check       string
		age         time.Duration
		wantRescued bool
	}
	jobs := []stuckJob{
		{check: "ignored-3m", age: 3 * time.Minute},
		{check: "ignored-6m50s", age: 6*time.Minute + 50*time.Second},
		{check: "rescued-7m5s", age: 7*time.Minute + 5*time.Second, wantRescued: true},
		{check: "rescued-8m", age: 8 * time.Minute, wantRescued: true},
	}
	now := time.Now().UTC()
	ids := make(map[int64]string, len(jobs))
	for _, tc := range jobs {
		res, err := producer.Insert(ctx, flow.CheckRunArgs{
			Org: "acme", DecisionID: "s199", Check: tc.check,
		}, nil)
		if err != nil {
			t.Fatalf("insert %s: %v", tc.check, err)
		}
		id := res.Job.ID
		ids[id] = tc.check
		at := now.Add(-tc.age)
		if _, err := admin.Exec(ctx, `
			UPDATE public.river_job
			SET state = 'running', attempt = 1, max_attempts = 2,
			    attempted_at = $2, scheduled_at = $2,
			    metadata = '{}'::jsonb, errors = NULL, finalized_at = NULL
			WHERE id = $1`, id, at); err != nil {
			t.Fatalf("mark %s running: %v", tc.check, err)
		}
	}

	if err := client.Start(ctx); err != nil {
		t.Fatalf("start serve queue client: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	})

	type row struct {
		state       string
		rescueCount int
		errCount    int
		firstError  string
	}
	readRows := func() map[string]row {
		t.Helper()
		out := map[string]row{}
		rows, err := admin.Query(ctx, `
			SELECT id, state::text,
			       coalesce((metadata->>'river:rescue_count')::int, 0),
			       coalesce(array_length(errors, 1), 0),
			       coalesce(errors[1]->>'error', '')
			FROM public.river_job
			WHERE kind = $1`, flow.KindCheckRun)
		if err != nil {
			t.Fatalf("read check.run rows: %v", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var r row
			if err := rows.Scan(&id, &r.state, &r.rescueCount, &r.errCount, &r.firstError); err != nil {
				t.Fatalf("scan check.run row: %v", err)
			}
			name, ok := ids[id]
			if !ok {
				t.Fatalf("unexpected check.run job id %d", id)
			}
			out[name] = r
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("iterate check.run rows: %v", err)
		}
		return out
	}

	// River's rescuer runs its first pass immediately (after its start
	// stagger) once serve is leader. Wait until both past-7-minute jobs are
	// rescued.
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows := readRows()
		if len(rows) == len(jobs) && rows["rescued-7m5s"].rescueCount > 0 && rows["rescued-8m"].rescueCount > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve rescuer did not rescue stuck check.run jobs within 10s: %+v", rows)
		}
		time.Sleep(25 * time.Millisecond)
	}
	got := readRows()
	for _, tc := range jobs {
		r, ok := got[tc.check]
		if !ok {
			t.Fatalf("missing row for %s", tc.check)
		}
		if tc.wantRescued {
			if r.state != "retryable" && r.state != "available" {
				t.Errorf("%s state = %q, want retryable or available", tc.check, r.state)
			}
			if r.rescueCount != 1 {
				t.Errorf("%s rescue_count = %d, want 1", tc.check, r.rescueCount)
			}
			if r.errCount != 1 || !strings.Contains(r.firstError, "Stuck job rescued by JobRescuer") {
				t.Errorf("%s errors = %d (%q), want one rescue error", tc.check, r.errCount, r.firstError)
			}
		} else {
			if r.state != "running" {
				t.Errorf("%s state = %q, want running (ignored until past %s, not discarded as unknown kind)", tc.check, r.state, checkrun.WorkerRescueAfter)
			}
			if r.rescueCount != 0 || r.errCount != 0 {
				t.Errorf("%s rescue_count/errors = %d/%d, want 0/0 before %s", tc.check, r.rescueCount, r.errCount, checkrun.WorkerRescueAfter)
			}
		}
	}
}

func sealWorkerKeyOnly(t *testing.T, name string, value []byte) (string, string) {
	t.Helper()
	id := sopsagetest.NewIdentity(t)
	dir := filepath.Join(t.TempDir(), "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sopsagetest.Seal(t, dir, secrets.Worker, name, value, id)
	return dir, id.Path
}

func TestS_199_5_WorkerModelKeyLoaderAndWorkerWarnings(t *testing.T) {
	const keyMarker = "s199-worker-key-MARKER"
	_, ts := startFakeForCLI(t, `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}"}}`)

	t.Run("allowed and denied hosts", func(t *testing.T) {
		dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
		allowCLIWorkerHost(t, dir, idPath, ts.URL)
		src, err := loadWorkerModelKeys(dir, idPath)
		if err != nil {
			t.Fatalf("loadWorkerModelKeys: %v", err)
		}
		defer src.Destroy()
		if missing := src.MissingHostBindings(); len(missing) != 0 {
			t.Errorf("missing bindings = %v", missing)
		}
		sec, err := src.Key(secrets.WorkerModelAPIKey, ts.URL+"/v1")
		if err != nil || sec.IsEmpty() {
			t.Fatalf("allowed Key: %v", err)
		}
		if strings.Contains(sec.String(), keyMarker) {
			t.Error("secret formatting leaked key")
		}
		sec.Clear()
		if _, err := src.Key(secrets.WorkerModelAPIKey, "https://attacker.invalid/v1"); err == nil {
			t.Error("unlisted host released key")
		} else if me, ok := models.AsError(err); !ok || me.Code != models.CodeModelHostNotAllowed {
			t.Errorf("unlisted host error = %v", err)
		}
		// Reserved `_hosts` name never resolves to the host list as a key.
		if _, err := src.Key(secrets.WorkerModelAPIKeyHosts, ts.URL+"/v1"); err == nil {
			t.Error("reserved _hosts key name resolved")
		} else if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), keyMarker) {
			t.Errorf("reserved name error leaked content: %v", err)
		}
	})

	t.Run("key without hosts warns with key name and starts", func(t *testing.T) {
		dir, idPath := sealWorkerKeyOnly(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
		src, err := loadWorkerModelKeys(dir, idPath)
		if err != nil {
			t.Fatalf("loadWorkerModelKeys: %v", err)
		}
		defer src.Destroy()
		missing := src.MissingHostBindings()
		if len(missing) != 1 || missing[0] != secrets.WorkerModelAPIKey {
			t.Fatalf("missing bindings = %v", missing)
		}
		var buf bytes.Buffer
		writeMissingHostBindingWarnings(&buf, missing)
		warn := buf.String()
		if !strings.Contains(warn, "warning") || !strings.Contains(warn, secrets.WorkerModelAPIKey) ||
			!strings.Contains(warn, secrets.WorkerModelAPIKeyHosts) {
			t.Errorf("warning = %q", warn)
		}
		if strings.Contains(warn, keyMarker) {
			t.Errorf("warning leaked key material: %q", warn)
		}
		if _, err := src.Key(secrets.WorkerModelAPIKey, ts.URL+"/v1"); err == nil {
			t.Error("key without binding released")
		} else if me, ok := models.AsError(err); !ok || me.Code != models.CodeModelHostNotAllowed {
			t.Errorf("missing binding error = %v, want model_host_not_allowed", err)
		}
	})

	t.Run("malformed binding fails load without leaking content", func(t *testing.T) {
		const badMarker = "bad-host-marker-MUST-NOT-LEAK.example"
		dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
		setCLIWorkerSecret(t, dir, idPath, secrets.WorkerModelAPIKeyHosts, []byte("https://"+badMarker+"/v1"))
		_, err := loadWorkerModelKeys(dir, idPath)
		if err == nil {
			t.Fatal("malformed host binding loaded")
		}
		if me, ok := models.AsError(err); !ok || me.Code != models.CodeModelConfigInvalid {
			t.Errorf("malformed binding error = %v, want model_config_invalid", err)
		}
		if !strings.Contains(err.Error(), secrets.WorkerModelAPIKeyHosts) {
			t.Errorf("malformed binding error did not name the binding value: %v", err)
		}
		if strings.Contains(err.Error(), badMarker) || strings.Contains(err.Error(), keyMarker) {
			t.Errorf("malformed binding error leaked content: %v", err)
		}
	})

	t.Run("worker refuses malformed binding at start", func(t *testing.T) {
		const badMarker = "startup-malformed-marker.example"
		dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
		setCLIWorkerSecret(t, dir, idPath, secrets.WorkerModelAPIKeyHosts, []byte("https://"+badMarker+"/v1"))
		t.Setenv(settings.EnvDatabaseURL, "postgres://unused")
		t.Setenv(settings.EnvSecretsDir, dir)
		t.Setenv(settings.EnvAgeIdentityFile, idPath)
		var out, errOut bytes.Buffer
		if code := runWorker(nil, &out, &errOut); code != 1 {
			t.Fatalf("worker exit = %d, want 1", code)
		}
		text := errOut.String()
		if !strings.Contains(text, secrets.WorkerModelAPIKeyHosts) {
			t.Errorf("worker start error did not name binding value: %q", text)
		}
		if strings.Contains(text, badMarker) || strings.Contains(text, keyMarker) {
			t.Errorf("worker start error leaked content: %q", text)
		}
	})

	t.Run("workerKeySource no settings stays fail-closed", func(t *testing.T) {
		src, err := workerKeySource(settings.Settings{})
		if err != nil || src == nil {
			t.Fatalf("workerKeySource: %v", err)
		}
		defer src.Destroy()
		if _, err := src.Key(secrets.WorkerModelAPIKey, ts.URL+"/v1"); err == nil {
			t.Error("unconfigured key source released a key")
		} else if me, ok := models.AsError(err); !ok || me.Code != models.CodeModelKeyUnavailable {
			t.Errorf("unconfigured error = %v, want model_key_unavailable", err)
		}
	})
}

func TestS_199_5_ProbeCLIHostBindingRefusals(t *testing.T) {
	const keyMarker = "s199-probe-key-MARKER"
	sc, _ := startFakeForCLI(t, `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}"}}`)
	var calls atomic.Int64
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		sc.Handler().ServeHTTP(w, r)
	}))
	defer gate.Close()

	t.Run("allowed host succeeds", func(t *testing.T) {
		dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
		allowCLIWorkerHost(t, dir, idPath, gate.URL)
		before := calls.Load()
		code, out, errOut := runModelsCLI(probeCLIArgs(gate.URL+"/v1", "openai-compatible", "probe-model", secrets.WorkerModelAPIKey, dir, idPath)...)
		if code != 0 || errOut != "" {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut, out)
		}
		if calls.Load() <= before {
			t.Error("allowed probe made no request")
		}
	})

	t.Run("wrong host, missing binding, malformed and reserved name exit 2 before call", func(t *testing.T) {
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("unlisted server was called")
		}))
		defer other.Close()
		cases := []struct {
			name     string
			seal     func(t *testing.T, dir, idPath string)
			keyName  string
			wantCode string
			wantName string
			noLeak   string
		}{
			{
				name: "wrong host",
				seal: func(t *testing.T, dir, idPath string) {
					allowCLIWorkerHost(t, dir, idPath, other.URL)
				},
				keyName:  secrets.WorkerModelAPIKey,
				wantCode: models.CodeModelHostNotAllowed,
				noLeak:   strings.TrimPrefix(other.URL, "http://"),
			},
			{
				name:     "missing binding",
				seal:     func(t *testing.T, dir, idPath string) {},
				keyName:  secrets.WorkerModelAPIKey,
				wantCode: models.CodeModelHostNotAllowed,
			},
			{
				name: "malformed binding",
				seal: func(t *testing.T, dir, idPath string) {
					setCLIWorkerSecret(t, dir, idPath, secrets.WorkerModelAPIKeyHosts, []byte("https://malformed-marker.example/v1"))
				},
				keyName:  secrets.WorkerModelAPIKey,
				wantCode: models.CodeModelConfigInvalid,
				wantName: secrets.WorkerModelAPIKeyHosts,
				noLeak:   "malformed-marker.example",
			},
			{
				name: "reserved hosts name as key name",
				seal: func(t *testing.T, dir, idPath string) {
					allowCLIWorkerHost(t, dir, idPath, gate.URL)
				},
				keyName:  secrets.WorkerModelAPIKeyHosts,
				wantCode: models.CodeModelConfigInvalid,
				noLeak:   strings.TrimPrefix(gate.URL, "http://"),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var before int64 = calls.Load()
				dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
				tc.seal(t, dir, idPath)
				code, out, errOut := runModelsCLI(probeCLIArgs(gate.URL+"/v1", "openai-compatible", "probe-model", tc.keyName, dir, idPath)...)
				if code != 2 || out != "" || !strings.Contains(errOut, tc.wantCode) {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 2 %s", code, out, errOut, tc.wantCode)
				}
				if calls.Load() != before {
					t.Errorf("refused probe made %d calls", calls.Load()-before)
				}
				if tc.wantName != "" && !strings.Contains(errOut, tc.wantName) {
					t.Errorf("refusal did not name %s: %q", tc.wantName, errOut)
				}
				if strings.Contains(errOut, keyMarker) || (tc.noLeak != "" && strings.Contains(errOut, tc.noLeak)) {
					t.Errorf("refusal leaked content: %q", errOut)
				}
			})
		}
	})
}

func TestS_199_6_EvalCLIHostBindingRefusals(t *testing.T) {
	const keyMarker = "s199-eval-key-MARKER"
	newEvalCase := func(t *testing.T, baseURL string) (cfgPath, corpus string) {
		t.Helper()
		dir := t.TempDir()
		cfgPath = writeEvalCLIConfig(t, dir, "real", map[string]any{
			"provider":          "openai-compatible",
			"model":             "open-weight-v1",
			"base_url":          baseURL,
			"api_key_name":      "model_api_key",
			"price":             map[string]any{"input_micros_per_mtok": 1000, "output_micros_per_mtok": 2000},
			"max_output_tokens": 512,
		})
		corpus = filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		return cfgPath, corpus
	}
	runEval := func(t *testing.T, cfgPath, corpus, secretsDir, identityPath string) (int, string, string) {
		t.Helper()
		return runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json", "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
			"--max-model-calls", "5", "--max-cost-micros", "1000000",
			"--rate-limit-rpm", "600000", "--call-timeout", "5")
	}

	t.Run("allowed host succeeds", func(t *testing.T) {
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeCLIChat(w, `{"verdict":"deny","findings":[]}`, "stop", map[string]any{"prompt_tokens": 10, "completion_tokens": 5})
		})
		cfgPath, corpus := newEvalCase(t, srv.baseURL)
		dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
		allowCLIWorkerHost(t, dir, idPath, srv.baseURL)
		code, out, errOut := runEval(t, cfgPath, corpus, dir, idPath)
		if code != 0 || errOut != "" {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut, out)
		}
		if srv.count() != 1 {
			t.Errorf("calls = %d, want 1", srv.count())
		}
	})

	t.Run("wrong host missing malformed and reserved name exit 2 before call", func(t *testing.T) {
		var calls atomic.Int64
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			writeCLIChat(w, `{"verdict":"deny","findings":[]}`, "stop", map[string]any{"prompt_tokens": 10, "completion_tokens": 5})
		})
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("unlisted eval server called")
		}))
		defer other.Close()
		cfgPath, corpus := newEvalCase(t, srv.baseURL)

		// Reserved key name config.
		reservedDir := t.TempDir()
		reservedCfg := writeEvalCLIConfig(t, reservedDir, "real", map[string]any{
			"provider":          "openai-compatible",
			"model":             "open-weight-v1",
			"base_url":          srv.baseURL,
			"api_key_name":      "model_api_key_hosts",
			"price":             map[string]any{"input_micros_per_mtok": 1000, "output_micros_per_mtok": 2000},
			"max_output_tokens": 512,
		})
		reservedCorpus := filepath.Join(reservedDir, "corpus")
		copyEvalCLICase(t, reservedCorpus, "auth-backdoor", "auth-backdoor-001")

		cases := []struct {
			name     string
			seal     func(t *testing.T, dir, idPath string)
			cfg      string
			corpus   string
			wantCode string
			wantName string
			noLeak   string
		}{
			{
				name: "wrong host",
				seal: func(t *testing.T, dir, idPath string) {
					allowCLIWorkerHost(t, dir, idPath, other.URL)
				},
				cfg: cfgPath, corpus: corpus,
				wantCode: models.CodeModelHostNotAllowed,
				noLeak:   strings.TrimPrefix(other.URL, "http://"),
			},
			{
				name:     "missing binding",
				seal:     func(t *testing.T, dir, idPath string) {},
				cfg:      cfgPath,
				corpus:   corpus,
				wantCode: models.CodeModelHostNotAllowed,
			},
			{
				name: "malformed binding",
				seal: func(t *testing.T, dir, idPath string) {
					setCLIWorkerSecret(t, dir, idPath, secrets.WorkerModelAPIKeyHosts, []byte("https://malformed-eval-marker.example/v1"))
				},
				cfg: cfgPath, corpus: corpus,
				wantCode: models.CodeModelConfigInvalid,
				wantName: secrets.WorkerModelAPIKeyHosts,
				noLeak:   "malformed-eval-marker.example",
			},
			{
				name: "reserved hosts name as key name",
				seal: func(t *testing.T, dir, idPath string) {
					allowCLIWorkerHost(t, dir, idPath, srv.baseURL)
				},
				cfg: reservedCfg, corpus: reservedCorpus,
				wantCode: "model_api_key_hosts",
				noLeak:   strings.TrimPrefix(srv.baseURL, "http://"),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				before := calls.Load()
				dir, idPath := sealCLIWorkerKey(t, secrets.WorkerModelAPIKey, []byte(keyMarker))
				tc.seal(t, dir, idPath)
				code, out, errOut := runEval(t, tc.cfg, tc.corpus, dir, idPath)
				if code != 2 || out != "" || !strings.Contains(errOut, tc.wantCode) {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 2 %s", code, out, errOut, tc.wantCode)
				}
				if calls.Load() != before {
					t.Errorf("refused eval made %d calls", calls.Load()-before)
				}
				if tc.wantName != "" && !strings.Contains(errOut, tc.wantName) {
					t.Errorf("refusal did not name %s: %q", tc.wantName, errOut)
				}
				if strings.Contains(errOut, keyMarker) || (tc.noLeak != "" && strings.Contains(errOut, tc.noLeak)) {
					t.Errorf("refusal leaked content: %q", errOut)
				}
			})
		}
	})
}
