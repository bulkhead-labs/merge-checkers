package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

type doctorOptionalString struct {
	val string
	set bool
}

func (o *doctorOptionalString) String() string { return o.val }
func (o *doctorOptionalString) Set(v string) error {
	if o.set {
		return errors.New("flag may only be set once")
	}
	o.set = true
	o.val = v
	return nil
}

type doctorBranchList struct {
	values []string
	seen   map[string]bool
}

func (b *doctorBranchList) String() string { return strings.Join(b.values, ",") }
func (b *doctorBranchList) Set(v string) error {
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	if b.seen[v] {
		return fmt.Errorf("duplicate --branch %q", v)
	}
	b.seen[v] = true
	b.values = append(b.values, v)
	return nil
}

type signerDoctorTokens struct {
	client *signer.Client
}

func (s signerDoctorTokens) MintDoctorToken(ctx context.Context, repo string) (doctor.Token, error) {
	if s.client == nil {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "signer is unavailable"}
	}
	resp, err := s.client.MintReadToken(ctx, signer.MintRequest{Repo: repo, Purpose: "doctor"})
	if err != nil {
		var apiErr *signer.APIError
		if errors.As(err, &apiErr) {
			if apiErr.Status == 404 && apiErr.Code == "not_found" {
				return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenNotFound, Detail: "App is not installed on the repository"}
			}
			if apiErr.Code == "github_unavailable" {
				return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "the signer or GitHub didn't answer"}
			}
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "signer refused the doctor read token"}
		}
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "signer is unavailable"}
	}
	if resp.Token == "" {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "signer returned an empty doctor read token"}
	}
	return doctor.Token{Value: resp.Token, Permissions: resp.Permissions, Repository: resp.Repository}, nil
}

// runDoctor handles both `mc doctor --host ...` (unchanged) and the core
// org/repo report: `mc doctor --org ORG [--repo OWNER/REPO] [--branch B]...
// [--format markdown|json|agent]`.
func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "--host" {
		return doctor.RunHost(ctx, args, stdout, stderr, loadMirrorReadS3Source)
	}
	fs := flag.NewFlagSet("mc doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var org, repo, format doctorOptionalString
	var branches doctorBranchList
	fs.Var(&org, "org", "organization login")
	fs.Var(&repo, "repo", "repository owner/name filter")
	fs.Var(&branches, "branch", "protected branch (repeatable)")
	fs.Var(&format, "format", "markdown, json or agent")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc doctor: %v\n", err)
		writeDoctorUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc doctor: unexpected argument %q\n", fs.Arg(0))
		writeDoctorUsage(stderr)
		return 2
	}
	if !org.set || !doctor.ValidOrg(org.val) {
		if !org.set {
			fmt.Fprintln(stderr, "mc doctor: --org is required")
		} else {
			fmt.Fprintln(stderr, "mc doctor: invalid --org value")
		}
		writeDoctorUsage(stderr)
		return 2
	}
	repoArg := ""
	if repo.set {
		if !doctor.ValidRepo(repo.val) {
			fmt.Fprintln(stderr, "mc doctor: --repo must be OWNER/REPO")
			writeDoctorUsage(stderr)
			return 2
		}
		owner, _, _ := strings.Cut(repo.val, "/")
		if !strings.EqualFold(owner, org.val) {
			fmt.Fprintln(stderr, "mc doctor: --repo must belong to --org")
			writeDoctorUsage(stderr)
			return 2
		}
		repoArg = repo.val
	}
	formatArg := "markdown"
	if format.set {
		formatArg = format.val
	}
	switch formatArg {
	case "markdown", "json", "agent":
	default:
		fmt.Fprintln(stderr, "mc doctor: --format must be markdown, json or agent")
		writeDoctorUsage(stderr)
		return 2
	}
	for _, b := range branches.values {
		if !doctor.ValidBranch(b) {
			fmt.Fprintln(stderr, "mc doctor: invalid --branch value")
			writeDoctorUsage(stderr)
			return 2
		}
	}

	apiURL := os.Getenv(settings.EnvGitHubAPIURL)
	if apiURL == "" {
		fmt.Fprintln(stderr, "mc doctor: "+settings.EnvGitHubAPIURL+" is required")
		return 1
	}
	signerURL := os.Getenv(settings.EnvSignerURL)
	if signerURL == "" {
		fmt.Fprintln(stderr, "mc doctor: "+settings.EnvSignerURL+" is required")
		return 1
	}
	client, err := gh.New(apiURL, nil)
	if err != nil {
		fmt.Fprintln(stderr, "mc doctor: invalid "+settings.EnvGitHubAPIURL)
		return 1
	}
	signerClient, err := signer.NewClient(signerURL, nil)
	if err != nil {
		fmt.Fprintln(stderr, "mc doctor: invalid "+settings.EnvSignerURL)
		return 1
	}
	var appID int64
	if raw := os.Getenv(settings.EnvGitHubAppID); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			appID = v
		}
	}
	report, err := doctor.Run(ctx, doctor.Request{
		Org:      org.val,
		Repo:     repoArg,
		Branches: branches.values,
		AppID:    appID,
		Client:   client,
		Tokens:   signerDoctorTokens{client: signerClient},
	})
	if err != nil {
		fmt.Fprintf(stderr, "mc doctor: %v\n", err)
		return 1
	}
	switch formatArg {
	case "json":
		if err := doctor.WriteJSON(stdout, report); err != nil {
			fmt.Fprintln(stderr, "mc doctor: report encode failed")
			return 1
		}
	case "agent":
		if err := doctor.RenderAgent(stdout, report); err != nil {
			fmt.Fprintln(stderr, "mc doctor: report encode failed")
			return 1
		}
	default:
		if err := doctor.RenderMarkdown(stdout, report); err != nil {
			fmt.Fprintln(stderr, "mc doctor: report encode failed")
			return 1
		}
	}
	if report.HasNonOK() {
		return 1
	}
	return 0
}

func writeDoctorUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc doctor --org ORG [--repo OWNER/REPO] [--branch B]... [--format markdown|json|agent]")
	fmt.Fprintln(w, "       mc doctor --host [--secrets-dir DIR --age-identity-file FILE]")
}
