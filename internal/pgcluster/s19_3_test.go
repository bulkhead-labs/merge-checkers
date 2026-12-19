package pgcluster

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestS_19_3_ParallelClustersStaySeparateAndCleanUp(t *testing.T) {
	shortXDG(t)
	base := nonTempUnitBase(t, "s19-3")
	aDir := filepath.Join(base, "a")
	bDir := filepath.Join(base, "b")
	a := startClusterT(t, aDir, true)
	b := startClusterT(t, bDir, true)

	if a.StateDir() == b.StateDir() {
		t.Errorf("state dirs are equal: %s", a.StateDir())
	}
	if a.SocketDir() == b.SocketDir() {
		t.Errorf("socket dirs are equal: %s", a.SocketDir())
	}
	if a.DSN("postgres") == b.DSN("postgres") {
		t.Errorf("DSNs are equal: %s", a.DSN("postgres"))
	}
	for _, c := range []*Cluster{a, b} {
		for _, reported := range []string{
			filepath.Join(c.StateDir(), "pg", "data"),
			filepath.Join(c.StateDir(), "pg", "postgres.log"),
		} {
			if underDir(reported, os.TempDir()) {
				t.Errorf("cluster path %s sits under os.TempDir()", reported)
			}
		}
	}

	queryDataDir := func(t *testing.T, c *Cluster) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, c.DSN("postgres"))
		if err != nil {
			t.Fatalf("connect cluster %s: %v", c.StateDir(), err)
		}
		defer conn.Close(context.Background())
		var dataDir string
		if err := conn.QueryRow(ctx, "SHOW data_directory").Scan(&dataDir); err != nil {
			t.Fatalf("SHOW data_directory: %v", err)
		}
		return dataDir
	}
	aData := queryDataDir(t, a)
	bData := queryDataDir(t, b)
	if aData == bData {
		t.Errorf("both clusters report data_directory %q", aData)
	}

	aSock := a.SocketDir()
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
	if err := a.Stop(stopCtx); err != nil {
		cancelStop()
		t.Fatalf("stop a: %v", err)
	}
	cancelStop()
	if _, err := os.Stat(aDir); !os.IsNotExist(err) {
		t.Errorf("temporary state dir %s still exists after Stop: %v", aDir, err)
	}
	if _, err := os.Stat(aSock); !os.IsNotExist(err) {
		t.Errorf("socket dir %s still exists after Stop: %v", aSock, err)
	}
	// Stopping one cluster leaves the other serving.
	_ = queryDataDir(t, b)

	bSock := b.SocketDir()
	stopCtx, cancelStop = context.WithTimeout(context.Background(), 20*time.Second)
	if err := b.Stop(stopCtx); err != nil {
		cancelStop()
		t.Fatalf("stop b: %v", err)
	}
	cancelStop()
	if _, err := os.Stat(bDir); !os.IsNotExist(err) {
		t.Errorf("temporary state dir %s still exists after Stop: %v", bDir, err)
	}
	if _, err := os.Stat(bSock); !os.IsNotExist(err) {
		t.Errorf("socket dir %s still exists after Stop: %v", bSock, err)
	}
}
