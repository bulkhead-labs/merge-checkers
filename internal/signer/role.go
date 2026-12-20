package signer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

const databaseRole = "mc_signer"

// RoleConfig is the non-secret deployment configuration plus the App JWT
// signer seam loaded by cmd/mc from the encrypted secrets path. Verifier is a
// test seam; nil uses the default WebAuthnVerifier.
type RoleConfig struct {
	DatabaseURL  string
	ListenAddr   string
	GitHubAPIURL string
	AppID        string
	Signer       appkey.JWTSigner
	Verifier     ReleaseVerifier
}

// Run starts the signer role: validates settings, creates the explicit GitHub
// client, requires the database session user to be mc_signer, binds a loopback
// listener, prints one ready line and serves until ctx is canceled.
func Run(ctx context.Context, cfg RoleConfig, stdout io.Writer) error {
	switch {
	case cfg.DatabaseURL == "":
		return errors.New("signer: MC_DATABASE_URL is required")
	case cfg.ListenAddr == "":
		return errors.New("signer: MC_LISTEN_ADDR is required")
	case cfg.GitHubAPIURL == "":
		return errors.New("signer: MC_GITHUB_API_URL is required")
	case cfg.AppID == "":
		return errors.New("signer: MC_GITHUB_APP_ID is required")
	case cfg.Signer == nil:
		return errors.New("signer: App key signer is required")
	}
	ghClient, err := gh.New(cfg.GitHubAPIURL, nil)
	if err != nil {
		return fmt.Errorf("signer: %w", err)
	}
	appClient, err := ghClient.NewAppClient(cfg.Signer, cfg.AppID)
	if err != nil {
		return fmt.Errorf("signer: %w", err)
	}

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("signer: open database: %w", err)
	}
	defer pool.Close()
	pingCtx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
	err = pool.Ping(pingCtx)
	cancelPing()
	if err != nil {
		return fmt.Errorf("signer: connect database: %w", err)
	}
	var sessionUser string
	if err := pool.QueryRow(ctx, "SELECT session_user").Scan(&sessionUser); err != nil {
		return fmt.Errorf("signer: read session_user: %w", err)
	}
	if sessionUser != databaseRole {
		return fmt.Errorf("signer: database session_user is %q, want %s", sessionUser, databaseRole)
	}

	service, err := NewService(pool, appClient, cfg.Verifier)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("signer: listen: %w", err)
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		_ = listener.Close()
		return fmt.Errorf("signer: listen address %s is not loopback", cfg.ListenAddr)
	}
	server := &http.Server{
		Handler:           service.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	url := "http://" + listener.Addr().String()
	line, err := json.Marshal(struct {
		Event string `json:"event"`
		URL   string `json:"url"`
	}{Event: "ready", URL: url})
	if err != nil {
		_ = listener.Close()
		return fmt.Errorf("signer: encode ready line: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		_ = listener.Close()
		return fmt.Errorf("signer: write ready line: %w", err)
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
			return fmt.Errorf("signer: serve: %w", err)
		}
		return nil
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("signer: serve: %w", err)
		}
		return nil
	}
}
