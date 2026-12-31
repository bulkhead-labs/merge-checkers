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
	s382HelperEnv   = "PGCLUSTER_S382_HELPER"
	s382HelperState = "PGCLUSTER_S382_STATE"
)

// TestS382CommitHelper is the child process for
// TestS_382_1_DefaultCommitSurvivesSIGKILL. It starts a cluster, creates a
// marker table on a synchronous connection, commits a row on a default
// connection, and waits to be killed.
func TestS382CommitHelper(t *testing.T) {
	if os.Getenv(s382HelperEnv) != "1" {
		return
	}
	stateDir := os.Getenv(s382HelperState)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	c, err := Start(ctx, Config{StateDir: stateDir})
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper start: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("PID=%d\n", c.PID())

	// Create the marker table on a connection that asks for a durable commit,
	// so only the row committed on the default connection can be at risk.
	setupCtx, cancelSetup := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelSetup()
	cfg, err := pgx.ParseConfig(c.DSN("postgres"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper parse config: %v\n", err)
		os.Exit(2)
	}
	cfg.RuntimeParams["synchronous_commit"] = "on"
	conn, err := pgx.ConnectConfig(setupCtx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper connect setup: %v\n", err)
		os.Exit(2)
	}
	if _, err := conn.Exec(setupCtx, "CREATE TABLE persist_marker (v int)"); err != nil {
		fmt.Fprintf(os.Stderr, "helper create table: %v\n", err)
		os.Exit(2)
	}
	_ = conn.Close(context.Background())

	// Commit the marker row on a default connection with no per-session
	// durability override: this is the commit whose survival is under test.
	conn, err = pgx.Connect(setupCtx, c.DSN("postgres"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper connect default: %v\n", err)
		os.Exit(2)
	}
	if _, err := conn.Exec(setupCtx, "INSERT INTO persist_marker VALUES (42)"); err != nil {
		fmt.Fprintf(os.Stderr, "helper insert marker: %v\n", err)
		os.Exit(2)
	}
	_ = conn.Close(context.Background())

	fmt.Printf("COMMITTED\n")
	for {
		time.Sleep(time.Hour)
	}
}

func TestS_382_1_DefaultCommitSurvivesSIGKILL(t *testing.T) {
	base := newUnitBase(t, "s382-commit")
	stateDir := filepath.Join(base, "state")
	cmd := exec.Command(os.Args[0], "-test.run=^TestS382CommitHelper$")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), s382HelperEnv+"=1", s382HelperState+"="+stateDir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	type helperLine struct {
		postPID   int
		committed bool
	}
	lineCh := make(chan helperLine, 1)
	readErr := make(chan error, 1)
	go func() {
		var hl helperLine
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case strings.HasPrefix(line, "PID="):
				pid, err := strconv.Atoi(strings.TrimPrefix(line, "PID="))
				if err != nil {
					readErr <- fmt.Errorf("parse helper pid line %q: %w", line, err)
					return
				}
				hl.postPID = pid
			case line == "COMMITTED":
				hl.committed = true
				lineCh <- hl
				return
			}
		}
		if err := scanner.Err(); err != nil {
			readErr <- err
			return
		}
		readErr <- errors.New("helper exited without committing the marker row")
	}()

	var helper helperLine
	select {
	case helper = <-lineCh:
	case err := <-readErr:
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper failed: %v\nstderr: %s", err, stderr.String())
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for helper commit\nstderr: %s", stderr.String())
	}
	if helper.postPID <= 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper reported postmaster pid %d", helper.postPID)
	}

	// kill -9 the parent as soon as the default commit has returned: Postgres
	// takes Pdeathsig SIGQUIT (immediate shutdown, no checkpoint) and the
	// cluster restarts through WAL recovery.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	_ = cmd.Wait()
	if !waitPIDGone(helper.postPID, 15*time.Second) {
		t.Fatalf("postmaster %d still running 15s after parent kill -9", helper.postPID)
	}

	c := startClusterT(t, stateDir, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.DSN("postgres"))
	if err != nil {
		t.Fatalf("connect restarted cluster: %v", err)
	}
	defer conn.Close(context.Background())

	var syncCommit string
	if err := conn.QueryRow(ctx, "SHOW synchronous_commit").Scan(&syncCommit); err != nil {
		t.Fatalf("SHOW synchronous_commit: %v", err)
	}
	if syncCommit != "on" {
		t.Errorf("default connection SHOW synchronous_commit = %q, want on", syncCommit)
	}

	var marker int
	err = conn.QueryRow(ctx, "SELECT v FROM persist_marker").Scan(&marker)
	if errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("committed marker row was lost after SIGKILL restart")
	} else if err != nil {
		t.Errorf("read marker row after restart: %v", err)
	} else if marker != 42 {
		t.Errorf("marker row after restart = %d, want 42", marker)
	}
}
