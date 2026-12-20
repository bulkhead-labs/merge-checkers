package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func runServe(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: mc serve")
		return 2
	}
	s := settings.Load(nil)
	required := []struct {
		env string
		val string
	}{
		{settings.EnvDatabaseURL, s.DatabaseURL},
		{settings.EnvListenAddr, s.ListenAddr},
	}
	for _, r := range required {
		if r.val == "" {
			fmt.Fprintf(stderr, "mc serve: %s is required\n", r.env)
			return 1
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runServeRole(ctx, s, stdout); err != nil {
		fmt.Fprintf(stderr, "mc serve: %v\n", err)
		return 1
	}
	return 0
}

func runServeRole(ctx context.Context, s settings.Settings, stdout io.Writer) error {
	pool, err := pgxpool.New(ctx, s.DatabaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer pool.Close()
	pingCtx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
	err = pool.Ping(pingCtx)
	cancelPing()
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	var sessionUser string
	var superuser bool
	var ownerMember bool
	if err := pool.QueryRow(ctx, `
		SELECT session_user, r.rolsuper, pg_catalog.pg_has_role(current_user, $1::name, 'MEMBER')
		FROM pg_catalog.pg_roles AS r
		WHERE r.rolname = current_user`, store.RoleOwner).Scan(&sessionUser, &superuser, &ownerMember); err != nil {
		return fmt.Errorf("inspect database role: %w", err)
	}
	if sessionUser != store.RoleApp {
		return fmt.Errorf("database session_user is %q, want %s", sessionUser, store.RoleApp)
	}
	if superuser {
		return fmt.Errorf("database role %s is a superuser; refusing", sessionUser)
	}
	if ownerMember {
		return fmt.Errorf("database role %s is a member of %s; refusing", sessionUser, store.RoleOwner)
	}

	handler := httpapi.NewServer(pool, httpapi.DefaultOptions()).Handler()
	listener, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		_ = listener.Close()
		return fmt.Errorf("listen address %s is not loopback", s.ListenAddr)
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// No global WriteTimeout: SSE streams manage per-write deadlines.
	}
	url := "http://" + listener.Addr().String()
	line, err := json.Marshal(struct {
		Event string `json:"event"`
		URL   string `json:"url"`
	}{Event: "ready", URL: url})
	if err != nil {
		_ = listener.Close()
		return fmt.Errorf("encode ready line: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		_ = listener.Close()
		return fmt.Errorf("write ready line: %w", err)
	}

	serveErr := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveErr <- err
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		if err := <-serveErr; err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
}
