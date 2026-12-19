package pgcluster

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	pdeathHelperEnv   = "PGCLUSTER_PDEATH_HELPER"
	pdeathHelperState = "PGCLUSTER_PDEATH_STATE"
)

// TestPdeathHelper is the child process for TestS_19_4_Kill9ParentStopsPostgres.
// It starts a cluster, prints the postmaster pid and waits to be killed.
func TestPdeathHelper(t *testing.T) {
	if os.Getenv(pdeathHelperEnv) != "1" {
		return
	}
	stateDir := os.Getenv(pdeathHelperState)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	c, err := Start(ctx, Config{StateDir: stateDir})
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper start: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("PID=%d\n", c.PID())
	for {
		time.Sleep(time.Hour)
	}
}

func TestS_19_4_Kill9ParentStopsPostgres(t *testing.T) {
	base := newUnitBase(t, "s19-4-pdeath")
	stateDir := filepath.Join(base, "state")
	cmd := exec.Command(os.Args[0], "-test.run=^TestPdeathHelper$")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), pdeathHelperEnv+"=1", pdeathHelperState+"="+stateDir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	pidCh := make(chan int, 1)
	readErr := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "PID=") {
				pid, err := strconv.Atoi(strings.TrimPrefix(line, "PID="))
				if err != nil {
					readErr <- fmt.Errorf("parse helper pid line %q: %w", line, err)
					return
				}
				pidCh <- pid
				return
			}
		}
		if err := scanner.Err(); err != nil {
			readErr <- err
			return
		}
		readErr <- errors.New("helper exited without printing PID")
	}()

	var postPID int
	select {
	case postPID = <-pidCh:
	case err := <-readErr:
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper failed: %v\nstderr: %s", err, stderr.String())
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for helper postmaster pid\nstderr: %s", stderr.String())
	}

	// kill -9 the parent: the postmaster must receive Pdeathsig and exit.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	_ = cmd.Wait()
	if !waitPIDGone(postPID, 10*time.Second) {
		t.Fatalf("postmaster %d still running 10s after parent kill -9", postPID)
	}

	// The state directory is reclaimable and starts again.
	c := startClusterT(t, stateDir, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		t.Fatalf("connect restarted cluster: %v", err)
	}
	defer conn.Close(context.Background())
	var one int
	if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("SELECT 1 = %d, %v", one, err)
	}
}

func TestS_19_4_ReclaimStaleOrphanThroughPidfile(t *testing.T) {
	shortXDG(t)
	base := newUnitBase(t, "s19-4-reclaim")
	stateDir := filepath.Join(base, "state")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	c, err := Start(ctx, Config{StateDir: stateDir})
	cancel()
	if err != nil {
		t.Fatalf("initial Start: %v", err)
	}
	sockDir := c.SocketDir()
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
	if err := c.Stop(stopCtx); err != nil {
		cancelStop()
		t.Fatalf("initial Stop: %v", err)
	}
	cancelStop()

	binDir, err := EnsureBinaries(context.Background())
	if err != nil {
		t.Fatalf("EnsureBinaries: %v", err)
	}
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		t.Fatalf("recreate socket dir: %v", err)
	}
	logPath := filepath.Join(base, "orphan.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open orphan log: %v", err)
	}
	orphan := exec.Command(filepath.Join(binDir, "postgres"),
		postgresArgs(filepath.Join(stateDir, "pg", "data"), sockDir)...)
	orphan.Stdout = logFile
	orphan.Stderr = logFile
	if err := orphan.Start(); err != nil {
		logFile.Close()
		t.Fatalf("start orphan postgres: %v", err)
	}
	_ = logFile.Close()
	orphanPID := orphan.Process.Pid
	orphanDone := make(chan error, 1)
	go func() { orphanDone <- orphan.Wait() }()

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 10*time.Second)
	err = connectSoon(waitCtx, dsnForSock(sockDir, "postgres"), 10*time.Second)
	cancelWait()
	if err != nil {
		_ = orphan.Process.Kill()
		t.Fatalf("orphan postgres never became ready: %v\n%s", err, readTail(logPath, 2048))
	}

	// Start on the same state dir whose owner lock is free must reclaim the
	// orphan through data/postmaster.pid.
	reclaimed := startClusterT(t, stateDir, true)
	if !waitPIDGone(orphanPID, 5*time.Second) {
		t.Fatalf("stale postgres %d was not stopped by Start", orphanPID)
	}
	select {
	case <-orphanDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("orphan postgres %d was not reaped", orphanPID)
	}
	if reclaimed.PID() == orphanPID {
		t.Logf("reclaimed postmaster reused pid %d", orphanPID)
	}
	qctx, cancelQuery := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelQuery()
	conn, err := pgx.Connect(qctx, reclaimed.DSN("postgres"))
	if err != nil {
		t.Fatalf("connect reclaimed cluster: %v", err)
	}
	defer conn.Close(context.Background())
	var one int
	if err := conn.QueryRow(qctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("SELECT 1 = %d, %v", one, err)
	}
}

func TestS_19_4_UnrelatedPidInPidfileIsNeverSignalled(t *testing.T) {
	base := newUnitBase(t, "s19-4-wrongpid")
	stateDir := filepath.Join(base, "state")
	helper := exec.Command("sleep", "60")
	if err := helper.Start(); err != nil {
		t.Fatalf("start sleep helper: %v", err)
	}
	helperDone := make(chan error, 1)
	go func() { helperDone <- helper.Wait() }()
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		select {
		case <-helperDone:
		case <-time.After(5 * time.Second):
			t.Errorf("sleep helper did not exit")
		}
	})
	helperPID := helper.Process.Pid

	dataDir := filepath.Join(stateDir, "pg", "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir data dir: %v", err)
	}
	pidfile := fmt.Sprintf("%d\n%d\n", helperPID, time.Now().Unix())
	if err := os.WriteFile(filepath.Join(dataDir, "postmaster.pid"), []byte(pidfile), 0o600); err != nil {
		t.Fatalf("write bogus postmaster.pid: %v", err)
	}

	c := startClusterT(t, stateDir, true)
	if !processAlive(helperPID) {
		t.Fatalf("unrelated pid %d was signalled", helperPID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		t.Fatalf("connect cluster: %v", err)
	}
	defer conn.Close(context.Background())
	var one int
	if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("SELECT 1 = %d, %v", one, err)
	}
	newPidData, err := os.ReadFile(filepath.Join(dataDir, "postmaster.pid"))
	if err != nil {
		t.Fatalf("read new postmaster.pid: %v", err)
	}
	if pid := parsePID(newPidData); pid != c.PID() {
		t.Errorf("postmaster.pid = %d, want new cluster pid %d", pid, c.PID())
	}
}

func TestS_19_4_LiveOwnerLockBlocksSecondStart(t *testing.T) {
	base := newUnitBase(t, "s19-4-lock")
	stateDir := filepath.Join(base, "state")
	c := startClusterT(t, stateDir, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	second, err := Start(ctx, Config{StateDir: stateDir, Temporary: true})
	if err == nil {
		_ = second.Stop(context.Background())
		t.Fatal("second Start on the same state dir succeeded while first owner is live")
	}
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("second Start error = %v, want ErrInUse", err)
	}
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		t.Fatalf("first cluster stopped serving: %v", err)
	}
	_ = conn.Close(context.Background())
}
