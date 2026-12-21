package devstack

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func readSupervisorRecord(t *testing.T, stackDir string) ProcessRecord {
	t.Helper()
	rec, err := readProcessRecord(filepath.Join(stackDir, supervisorPIDName))
	if err != nil {
		t.Fatalf("read supervisor.pid: %v", err)
	}
	return rec
}

func TestS_24_3_ProcessGroupsAndCleanStopIsolation(t *testing.T) {
	root := tempWorktreeRoot(t)
	grandchildFile := filepath.Join(t.TempDir(), "grandchild.pid")
	pA := startSupervisorConfig(t, helperConfig{
		Root:      root,
		Name:      "s24-groups",
		Roles:     []string{"serve", "signer"},
		RoleArgs:  map[string][]string{"serve": {"grandchild=" + grandchildFile}},
		Provision: "fake",
	})
	stackA := pA.stack.StackDir
	supRec := readSupervisorRecord(t, stackA)
	records := readRunPidRecords(t, stackA)
	for _, name := range []string{"serve", "signer", "ghfake"} {
		rec, ok := records[name]
		if !ok {
			t.Fatalf("missing pidfile for %s", name)
		}
		if rec.PGID != rec.PID {
			t.Errorf("%s pgid %d != pid %d", name, rec.PGID, rec.PID)
		}
		if rec.PGID == supRec.PGID || rec.PID == supRec.PID {
			t.Errorf("%s pid/pgid %d/%d overlaps supervisor pid/pgid %d/%d", name, rec.PID, rec.PGID, supRec.PID, supRec.PGID)
		}
		if rec.StartTicks == 0 || rec.Exe == "" || len(rec.Argv) == 0 {
			t.Errorf("%s pidfile is incomplete: %+v", name, rec)
		}
	}
	pgPID := readPostgresPID(t, stackA)
	_, pgPGRP, _, err := procStat(pgPID)
	if err != nil {
		t.Fatal(err)
	}
	if pgPGRP != pgPID {
		t.Errorf("postgres pgid %d != pid %d", pgPGRP, pgPID)
	}
	if pgPGRP == supRec.PGID {
		t.Errorf("postgres pgid equals supervisor pgid %d", supRec.PGID)
	}
	grandchildData, err := os.ReadFile(grandchildFile)
	if err != nil {
		t.Fatalf("read grandchild pidfile: %v", err)
	}
	var grandchildPID int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(grandchildData)), "%d", &grandchildPID); err != nil {
		t.Fatalf("parse grandchild pid %q: %v", grandchildData, err)
	}
	_, gcPGRP, _, err := procStat(grandchildPID)
	if err != nil {
		t.Fatal(err)
	}
	if gcPGRP != records["serve"].PGID {
		t.Errorf("grandchild pgid %d != serve pgid %d", gcPGRP, records["serve"].PGID)
	}

	// A second stack must be left untouched by stopping the first.
	pB := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-other"})
	stackB := pB.stack.StackDir
	bRecords := readRunPidRecords(t, stackB)
	bPG := readPostgresPID(t, stackB)
	bSock := dsnHost(t, pB.stack.DatabaseURL)
	bAPI, _ := url.Parse(pB.stack.Ghfake.APIURL)

	if code := pA.termAndWait(); code != 0 {
		t.Fatalf("supervisor exit code = %d, want 0; stderr=%s", code, pA.stderr.String())
	}
	for name, rec := range records {
		if !waitPIDGone(rec.PID, 5*time.Second) {
			t.Errorf("stack A %s pid %d survived stop", name, rec.PID)
		}
	}
	if !waitPIDGone(grandchildPID, 5*time.Second) {
		t.Errorf("grandchild pid %d survived stop", grandchildPID)
	}
	if !waitPIDGone(pgPID, 5*time.Second) {
		t.Errorf("postgres pid %d survived stop", pgPID)
	}
	for _, path := range []string{
		StackFilePath(stackA),
		filepath.Join(stackA, runDirName),
		filepath.Join(stackA, ghfakeDirName, "control.token"),
		filepath.Join(stackA, supervisorPIDName),
		dsnHost(t, pA.stack.DatabaseURL),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s still exists after clean stop (err=%v)", path, err)
		}
	}
	// Persistent state stays so a restart resumes.
	for _, path := range []string{
		filepath.Join(stackA, "pg", "data", "PG_VERSION"),
		filepath.Join(stackA, ghfakeDirName, "state.json"),
		filepath.Join(stackA, logsDirName, "ghfake.log"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("persistent state %s missing after stop: %v", path, err)
		}
	}

	// Stack B is untouched and still serves.
	if _, err := os.Stat(StackFilePath(stackB)); err != nil {
		t.Errorf("stack B stack.json gone: %v", err)
	}
	for name, rec := range bRecords {
		if !processAlive(rec.PID) {
			t.Errorf("stack B %s pid %d died when stack A stopped", name, rec.PID)
		}
	}
	if !processAlive(bPG) {
		t.Errorf("stack B postgres %d died", bPG)
	}
	if _, err := os.Stat(bSock); err != nil {
		t.Errorf("stack B socket dir %s gone: %v", bSock, err)
	}
	conn, err := net.DialTimeout("tcp", bAPI.Host, 2*time.Second)
	if err != nil {
		t.Errorf("stack B ghfake no longer listening: %v", err)
	} else {
		_ = conn.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dbc, err := pgx.Connect(ctx, pB.stack.DatabaseURL)
	if err != nil {
		t.Fatalf("connect stack B db after A stop: %v", err)
	}
	var one int
	if err := dbc.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Errorf("stack B query = %d, %v", one, err)
	}
	_ = dbc.Close(context.Background())
}

func TestS_24_3_IgnoreTermIsKilledAfterGrace(t *testing.T) {
	root := tempWorktreeRoot(t)
	p := startSupervisorConfig(t, helperConfig{
		Root:        root,
		Name:        "s24-ignore",
		Roles:       []string{"serve"},
		RoleArgs:    map[string][]string{"serve": {"ignore-term"}},
		StopGraceNS: int64(300 * time.Millisecond),
	})
	serveRec := readRunPidRecords(t, p.stack.StackDir)["serve"]
	start := time.Now()
	if code := p.termAndWait(); code != 0 {
		t.Fatalf("supervisor exit code = %d, want 0; stderr=%s", code, p.stderr.String())
	}
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond {
		t.Errorf("stop took %s, want at least the grace period before SIGKILL", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Errorf("stop took %s, want quick SIGKILL after grace", elapsed)
	}
	if !waitPIDGone(serveRec.PID, 2*time.Second) {
		t.Errorf("ignore-term serve pid %d survived SIGKILL", serveRec.PID)
	}
}

func TestS_24_3_SIGKILLSupervisorNoOrphansAndRestart(t *testing.T) {
	root := tempWorktreeRoot(t)
	p1 := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-kill"})
	stackDir := p1.stack.StackDir
	token := createGhfakeRepo(t, stackDir, "acme", "survivor")
	ghRec := readRunPidRecords(t, stackDir)["ghfake"]
	pgPID := readPostgresPID(t, stackDir)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cfg, err := pgx.ParseConfig(p1.stack.DatabaseURL)
	if err != nil {
		cancel()
		t.Fatalf("parse db dsn before kill: %v", err)
	}
	// The dev cluster runs with synchronous_commit=off; this setup connection
	// must make its marker commit durable before the immediate-shutdown path.
	cfg.RuntimeParams["synchronous_commit"] = "on"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		cancel()
		t.Fatalf("connect db before kill: %v", err)
	}
	var syncCommit string
	if err := conn.QueryRow(ctx, "SHOW synchronous_commit").Scan(&syncCommit); err != nil {
		cancel()
		t.Fatalf("show synchronous_commit: %v", err)
	}
	if syncCommit != "on" {
		cancel()
		t.Fatalf("synchronous_commit = %q, want on", syncCommit)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		cancel()
		t.Fatalf("begin marker tx: %v", err)
	}
	if _, err := tx.Exec(ctx, "CREATE TABLE persist_marker (v int)"); err != nil {
		cancel()
		t.Fatalf("create marker table: %v", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO persist_marker VALUES (42)"); err != nil {
		cancel()
		t.Fatalf("insert marker: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		cancel()
		t.Fatalf("commit marker tx: %v", err)
	}
	_ = conn.Close(context.Background())
	cancel()

	p1.kill()
	if !waitPIDGone(ghRec.PID, 15*time.Second) {
		t.Errorf("ghfake pid %d survived supervisor SIGKILL", ghRec.PID)
	}
	if !waitPIDGone(pgPID, 15*time.Second) {
		t.Errorf("postgres pid %d survived supervisor SIGKILL", pgPID)
	}
	// No Postgres process may still reference this stack's data directory.
	deadline := time.Now().Add(15 * time.Second)
	for {
		if !postgresWithDataDir(stackDir) {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("orphan postgres with data dir %s survived supervisor SIGKILL", stackDir)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	p2 := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-kill"})
	if p2.stack.StackDir != stackDir {
		t.Fatalf("restarted stack dir = %q, want %q", p2.stack.StackDir, stackDir)
	}
	client := githubClient(t, p2.stack.Ghfake.APIURL, token)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	repo, _, err := client.Repositories.Get(ctx2, "acme", "survivor")
	if err != nil || repo.GetName() != "survivor" {
		t.Fatalf("repo created before SIGKILL missing after restart: %v", err)
	}
	db2, err := pgx.Connect(ctx2, p2.stack.DatabaseURL)
	if err != nil {
		t.Fatalf("connect restarted db: %v", err)
	}
	defer db2.Close(context.Background())
	var marker int
	if err := db2.QueryRow(ctx2, "SELECT v FROM persist_marker").Scan(&marker); err != nil || marker != 42 {
		t.Fatalf("persist_marker = %d (%v), want 42", marker, err)
	}
}

func postgresWithDataDir(stackDir string) bool {
	dataDir := filepath.Clean(filepath.Join(stackDir, "pg", "data"))
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var pid int
		if _, err := fmt.Sscanf(entry.Name(), "%d", &pid); err != nil || pid <= 0 {
			continue
		}
		if !processAlive(pid) {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(string(data), "\x00")
		for i, arg := range args {
			if (arg == "-D" && i+1 < len(args) && filepath.Clean(args[i+1]) == dataDir) ||
				(strings.HasPrefix(arg, "-D") && filepath.Clean(strings.TrimPrefix(arg, "-D")) == dataDir) {
				return true
			}
		}
	}
	return false
}

func TestS_24_3_StalePidfileNeverSignalsUnrelatedProcess(t *testing.T) {
	root := tempWorktreeRoot(t)
	p1 := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-stale"})
	stackDir := p1.stack.StackDir
	oldRec := readRunPidRecords(t, stackDir)["ghfake"]
	ghPID := oldRec.PID
	pgPID := readPostgresPID(t, stackDir)
	p1.kill()
	_ = waitPIDGone(ghPID, 15*time.Second)
	_ = waitPIDGone(pgPID, 15*time.Second)
	if _, err := os.Stat(filepath.Join(stackDir, runDirName, "ghfake.pid")); err != nil {
		t.Fatalf("expected stale ghfake pidfile after SIGKILL: %v", err)
	}

	startUnrelated := func(argv0 string) *exec.Cmd {
		cmd := exec.Command("bash", "-c", fmt.Sprintf("exec -a %s sleep 300", argv0))
		if err := cmd.Start(); err != nil {
			t.Fatalf("start unrelated %s: %v", argv0, err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		return cmd
	}
	namedPostgres := startUnrelated("postgres")
	namedMC := startUnrelated("mc")
	if !processAlive(namedPostgres.Process.Pid) || !processAlive(namedMC.Process.Pid) {
		t.Fatal("unrelated processes did not start")
	}

	writeStale := func(name string, pid int) {
		_, pgrp, _, err := procStat(pid)
		if err != nil {
			t.Fatal(err)
		}
		rec := oldRec
		rec.PID = pid
		rec.PGID = pgrp
		// StartTicks, Exe and Argv stay those of the dead stack child: only
		// the pid (and process group) point at the unrelated live process.
		if err := writeProcessRecord(filepath.Join(stackDir, runDirName, name), rec); err != nil {
			t.Fatal(err)
		}
	}
	writeStale("ghfake.pid", namedPostgres.Process.Pid)
	writeStale("postgres.pid", namedMC.Process.Pid)
	// Also make the Postgres postmaster.pid stale and point at the unrelated
	// process named postgres; pgcluster.Reclaim must also refuse it.
	if err := os.WriteFile(filepath.Join(stackDir, "pg", "data", "postmaster.pid"),
		[]byte(fmt.Sprintf("%d\n%d\n", namedPostgres.Process.Pid, time.Now().Unix())), 0o600); err != nil {
		t.Fatal(err)
	}

	p2 := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-stale"})
	if !processAlive(namedPostgres.Process.Pid) {
		t.Fatalf("unrelated process named postgres was signalled by reclaim")
	}
	if !processAlive(namedMC.Process.Pid) {
		t.Fatalf("unrelated process named mc was signalled by reclaim")
	}
	if _, err := os.Stat(filepath.Join(stackDir, runDirName, "postgres.pid")); !os.IsNotExist(err) {
		t.Errorf("stale run/postgres.pid not removed: %v", err)
	}
	newRec := readRunPidRecords(t, stackDir)["ghfake"]
	if newRec.PID == namedPostgres.Process.Pid || newRec.PID == oldRec.PID {
		t.Errorf("new ghfake pidfile still stale: %+v", newRec)
	}
	if !processMatches(newRec) {
		t.Errorf("new ghfake pidfile does not match live ghfake: %+v", newRec)
	}
	if !processAlive(namedPostgres.Process.Pid) || !processAlive(namedMC.Process.Pid) {
		t.Errorf("unrelated process died during restarted stack startup")
	}
	_ = p2
}

func TestS_24_3_StopReclaimsMatchingStaleProcess(t *testing.T) {
	root := tempWorktreeRoot(t)
	stackDir, err := StackDir(root, "s24-reap")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stackDir, runDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	sleeper := exec.Command("sleep", "300")
	sleeper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := sleeper.Start(); err != nil {
		t.Fatalf("start sleeper: %v", err)
	}
	sleeperDone := make(chan struct{})
	go func() {
		_, _ = sleeper.Process.Wait()
		close(sleeperDone)
	}()
	t.Cleanup(func() {
		_ = sleeper.Process.Kill()
		select {
		case <-sleeperDone:
		case <-time.After(5 * time.Second):
		}
	})
	rec, err := waitExecRecord(sleeper.Process.Pid, sleeper.Path, sleeper.Args, 5*time.Second)
	if err != nil {
		t.Fatalf("capture sleeper record: %v", err)
	}
	if err := rec.complete(); err != nil {
		t.Fatalf("sleeper record incomplete: %v", err)
	}
	if !processAlive(sleeper.Process.Pid) {
		t.Fatalf("sleeper pid %d is not alive before Stop", sleeper.Process.Pid)
	}
	if !processMatches(rec) {
		t.Fatalf("sleeper record %+v does not match live process before Stop", rec)
	}
	if rec.PGID != sleeper.Process.Pid {
		t.Fatalf("sleeper pgid %d != pid %d before Stop", rec.PGID, sleeper.Process.Pid)
	}
	if err := writeProcessRecord(filepath.Join(stackDir, runDirName, "sleeper.pid"), rec); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Stop(ctx, root, "s24-reap", false); err != nil {
		t.Fatalf("Stop reclaim matching stale process: %v", err)
	}
	select {
	case <-sleeperDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("stale matching process %d was not stopped by Stop reclaim", sleeper.Process.Pid)
	}
	if entries, err := os.ReadDir(filepath.Join(stackDir, runDirName)); err == nil && len(entries) > 0 {
		t.Errorf("run dir remains after Stop reclaim: %v", entries)
	}
}
