package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func runSigner(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: mc signer")
		return 2
	}
	s := settings.Load(nil)
	required := []struct {
		env string
		val string
	}{
		{settings.EnvDatabaseURL, s.DatabaseURL},
		{settings.EnvListenAddr, s.ListenAddr},
		{settings.EnvGitHubAPIURL, s.GitHubAPIURL},
		{settings.EnvSecretsDir, s.SecretsDir},
		{settings.EnvAgeIdentityFile, s.AgeIdentityFile},
		{settings.EnvGitHubAppID, s.GitHubAppID},
	}
	for _, r := range required {
		if r.val == "" {
			fmt.Fprintf(stderr, "mc signer: %s is required\n", r.env)
			return 1
		}
	}
	appSigner, err := loadAppSigner(s.SecretsDir, s.AgeIdentityFile)
	if err != nil {
		fmt.Fprintf(stderr, "mc signer: load App key: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := signer.Run(ctx, signer.RoleConfig{
		DatabaseURL:  s.DatabaseURL,
		ListenAddr:   s.ListenAddr,
		GitHubAPIURL: s.GitHubAPIURL,
		AppID:        s.GitHubAppID,
		Signer:       appSigner,
	}, stdout); err != nil {
		fmt.Fprintf(stderr, "mc signer: %v\n", err)
		return 1
	}
	return 0
}
