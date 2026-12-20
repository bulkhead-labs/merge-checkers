package devstack

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestS_41_1_ProcessRecordWaitsForExec(t *testing.T) {
	const workers = 24
	const perWorker = 50

	var wg sync.WaitGroup
	failures := make(chan string, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				cmd := exec.Command("sleep", "30")
				cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				if err := cmd.Start(); err != nil {
					failures <- fmt.Sprintf("worker %d iteration %d: start: %v", worker, i, err)
					return
				}
				rec, err := waitExecRecord(cmd.Process.Pid, cmd.Path, cmd.Args, 5*time.Second)
				if err != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					failures <- fmt.Sprintf("worker %d iteration %d: waitExecRecord: %v", worker, i, err)
					continue
				}
				if err := rec.complete(); err != nil {
					failures <- fmt.Sprintf("worker %d iteration %d: record incomplete: %v (%+v)", worker, i, err, rec)
				}
				if !processMatches(rec) {
					failures <- fmt.Sprintf("worker %d iteration %d: record does not match live child: %+v", worker, i, rec)
				}
				if !sameSlice(rec.Argv, cmd.Args) {
					failures <- fmt.Sprintf("worker %d iteration %d: argv = %v, want %v", worker, i, rec.Argv, cmd.Args)
				}
				if rec.PGID != cmd.Process.Pid {
					failures <- fmt.Sprintf("worker %d iteration %d: pgid %d != pid %d", worker, i, rec.PGID, cmd.Process.Pid)
				}
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}(w)
	}
	wg.Wait()
	close(failures)
	shown := 0
	total := 0
	for msg := range failures {
		total++
		if shown < 20 {
			shown++
			t.Error(msg)
		}
	}
	if total > shown {
		t.Errorf("%d total failures", total)
	}
}

func TestS_41_1_IncompleteRecordIsNeverWritten(t *testing.T) {
	valid := ProcessRecord{
		PID:        12345,
		PGID:       12345,
		StartTicks: 67890,
		Exe:        "/usr/bin/sleep",
		Argv:       []string{"sleep", "30"},
	}
	if err := valid.complete(); err != nil {
		t.Fatalf("complete() rejected a valid record: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*ProcessRecord)
	}{
		{"missing argv", func(r *ProcessRecord) { r.Argv = nil }},
		{"empty argv", func(r *ProcessRecord) { r.Argv = []string{} }},
		{"missing exe", func(r *ProcessRecord) { r.Exe = "" }},
		{"missing start ticks", func(r *ProcessRecord) { r.StartTicks = 0 }},
		{"missing pid", func(r *ProcessRecord) { r.PID = 0 }},
	}
	dir := t.TempDir()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := valid
			rec.Argv = append([]string(nil), valid.Argv...)
			tc.mutate(&rec)
			if err := rec.complete(); err == nil {
				t.Errorf("complete() accepted %+v", rec)
			}
			path := filepath.Join(dir, fmt.Sprintf("write-%d.pid", i))
			if err := writeProcessRecord(path, rec); err == nil {
				t.Errorf("writeProcessRecord accepted %+v", rec)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("writeProcessRecord created %s for an incomplete record (err=%v)", path, err)
			}
			data, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			readPath := filepath.Join(dir, fmt.Sprintf("read-%d.pid", i))
			if err := os.WriteFile(readPath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readProcessRecord(readPath); err == nil {
				t.Errorf("readProcessRecord accepted incomplete record %+v", rec)
			}
		})
	}
}

func TestS_41_1_WaitExecRecordFailsWhenProcessExits(t *testing.T) {
	exited := exec.Command("true")
	if err := exited.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	start := time.Now()
	if _, err := waitExecRecord(exited.Process.Pid, exited.Path, exited.Args, 5*time.Second); err == nil {
		t.Fatal("waitExecRecord succeeded for an exited process")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("waitExecRecord took %s for an exited process, want a fast error", elapsed)
	}

	live := exec.Command("sleep", "30")
	live.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := live.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = live.Process.Kill()
		_ = live.Wait()
	})
	if _, err := waitExecRecord(live.Process.Pid, live.Path, live.Args, 5*time.Second); err != nil {
		t.Fatalf("capture live child: %v", err)
	}
	start = time.Now()
	if _, err := waitExecRecord(live.Process.Pid, live.Path, []string{"sleep", "31"}, 100*time.Millisecond); err == nil {
		t.Fatal("waitExecRecord succeeded for a process with a different argv")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("waitExecRecord with 100ms timeout took %s, want no hang", elapsed)
	}
}

func TestS_41_1_StartChildRecordsExecutedChild(t *testing.T) {
	fakeRole := buildFakeRole(t)
	root := tempWorktreeRoot(t)
	stackDir, err := StackDir(root, "s41-start")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for i := 0; i < 30; i++ {
		spec := childSpec{
			name:    "serve",
			exe:     fakeRole,
			args:    []string{"serve"},
			env:     append(baseEnv(os.Environ()), "MC_LISTEN_ADDR=127.0.0.1:0"),
			listen:  true,
			timeout: defaultStartTimeout,
		}
		c, err := startChild(ctx, stackDir, spec, nil, 2*time.Second)
		if err != nil {
			t.Fatalf("iteration %d: startChild: %v", i, err)
		}
		rec, err := readProcessRecord(childPIDPath(stackDir, "serve"))
		if err != nil {
			_ = stopChild(c, 2*time.Second)
			t.Fatalf("iteration %d: read serve.pid: %v", i, err)
		}
		if err := rec.complete(); err != nil {
			_ = stopChild(c, 2*time.Second)
			t.Fatalf("iteration %d: serve.pid incomplete: %v (%+v)", i, err, rec)
		}
		if !processMatches(rec) {
			_ = stopChild(c, 2*time.Second)
			t.Fatalf("iteration %d: serve.pid does not match live child: %+v", i, rec)
		}
		if err := stopChild(c, 2*time.Second); err != nil {
			t.Fatalf("iteration %d: stopChild: %v", i, err)
		}
	}
}
