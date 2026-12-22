package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror/verify"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

const HostSchema = "mc-doctor-host-v1"

// MirrorReadLoader loads secrets/mirror-read.sops.yaml through the command
// boundary's sealed SOPS+age path. It is injected by cmd/mc.
type MirrorReadLoader func(secretsDir, identityFile string) (s3.CredentialsSource, func(), error)

// Finding is one sanitized host doctor finding.
type Finding struct {
	ID       string `json:"id"`
	Scope    string `json:"scope"`
	Status   string `json:"status"`
	Evidence string `json:"evidence"`
	Expected string `json:"expected"`
	Fix      string `json:"fix"`
}

// HostReport is the versioned minimal host doctor JSON document.
type HostReport struct {
	Schema   string    `json:"schema"`
	Findings []Finding `json:"findings"`
}

const (
	findingBucket     = "BUCKET"
	findingConfig     = "CONFIG"
	findingEgress     = "EGRESS"
	findingReachable  = "REACHABLE"
	statusOK          = "ok"
	statusError       = "error"
	notConfiguredText = "not configured (optional)"
)

// RunHost executes `mc doctor --host [--secrets-dir DIR --age-identity-file
// FILE]` and returns exit 0 all ok, 1 any error finding, 2 usage. It never
// writes to S3 and never includes credentials, bodies or provider text.
func RunHost(ctx context.Context, args []string, stdout, stderr io.Writer, loader MirrorReadLoader) int {
	fs := flag.NewFlagSet("mc doctor --host", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	host := fs.Bool("host", false, "run host-side checks")
	secretsDir := fs.String("secrets-dir", "", "directory holding mirror-read.sops.yaml")
	ageIdentityFile := fs.String("age-identity-file", "", "path to the age identity file")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "mc doctor --host: %v\n", err)
		writeHostUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc doctor --host: unexpected argument %q\n", fs.Arg(0))
		writeHostUsage(stderr)
		return 2
	}
	if !*host {
		writeHostUsage(stderr)
		return 2
	}
	if (*secretsDir == "") != (*ageIdentityFile == "") {
		fmt.Fprintln(stderr, "mc doctor --host: --secrets-dir and --age-identity-file must be set together")
		return 2
	}

	findings, code := runHostChecks(ctx, *secretsDir, *ageIdentityFile, loader, os.Getenv)
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(HostReport{Schema: HostSchema, Findings: findings}); err != nil {
		fmt.Fprintln(stderr, "mc doctor --host: report encode failed")
		return 2
	}
	return code
}

func writeHostUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc doctor --host [--secrets-dir DIR --age-identity-file FILE]")
}

func okFinding(id, evidence string) Finding {
	return Finding{ID: id, Scope: "host", Status: statusOK, Evidence: evidence, Expected: hostExpected(id), Fix: ""}
}

func errorFinding(id, evidence, fix string) Finding {
	return Finding{ID: id, Scope: "host", Status: statusError, Evidence: evidence, Expected: hostExpected(id), Fix: fix}
}

func hostExpected(id string) string {
	switch id {
	case findingConfig:
		return "complete MC_MIRROR_S3_* settings and readable mirror-read.sops.yaml credentials (both --secrets-dir and --age-identity-file)"
	case findingEgress:
		return "HTTPS S3 endpoint (loopback HTTP only for tests), no userinfo/query/fragment, not metadata/link-local, with explicitly configured RFC1918 or permitted public addresses"
	case findingReachable:
		return "bucket versioning and object-lock configuration readable with the read-only mirror-read identity"
	case findingBucket:
		return "versioning Enabled, object lock Enabled, default retention Compliance with positive Days xor Years"
	default:
		return ""
	}
}

func runHostChecks(ctx context.Context, secretsDir, identityFile string, loader MirrorReadLoader, lookup func(string) string) ([]Finding, int) {
	anyS3 := lookup(settings.EnvMirrorS3Endpoint) != "" ||
		lookup(settings.EnvMirrorS3Region) != "" ||
		lookup(settings.EnvMirrorS3Bucket) != "" ||
		lookup(settings.EnvMirrorS3Prefix) != "" ||
		lookup(settings.EnvMirrorS3PathStyle) != ""
	anySecretFlags := secretsDir != "" || identityFile != ""
	if !anyS3 && !anySecretFlags {
		return []Finding{
			okFinding(findingBucket, notConfiguredText),
			okFinding(findingConfig, notConfiguredText),
			okFinding(findingEgress, notConfiguredText),
			okFinding(findingReachable, notConfiguredText),
		}, 0
	}

	configFinding := okFinding(findingConfig, "mirror settings and mirror-read credentials are valid")
	var cfg settings.MirrorS3
	settingsErr := error(nil)
	cfg, settingsErr = settings.LoadMirrorS3(lookup)
	if settingsErr != nil {
		configFinding = errorFinding(findingConfig, settingsErr.Error(),
			"set MC_MIRROR_S3_ENDPOINT, MC_MIRROR_S3_REGION and MC_MIRROR_S3_BUCKET; fix MC_MIRROR_S3_PREFIX/MC_MIRROR_S3_PATH_STYLE")
	}

	var source s3.CredentialsSource
	var destroy func()
	credsOK := false
	if settingsErr == nil {
		switch {
		case secretsDir == "" || identityFile == "":
			configFinding = errorFinding(findingConfig, "mirror-read credential paths are missing",
				"pass both --secrets-dir and --age-identity-file pointing at secrets/mirror-read.sops.yaml and its 0600 age identity")
		case loader == nil:
			configFinding = errorFinding(findingConfig, "mirror-read credential loader is unavailable",
				"run mc doctor --host from the mc binary")
		default:
			var lerr error
			source, destroy, lerr = loader(secretsDir, identityFile)
			if destroy != nil {
				defer func() {
					if destroy != nil {
						destroy()
					}
				}()
			}
			if lerr != nil || source == nil {
				configFinding = errorFinding(findingConfig, "mirror-read credentials are missing or invalid",
					"seal secrets/mirror-read.sops.yaml with s3_access_key_id and s3_secret_access_key and use its 0600 age identity")
			} else {
				credsOK = true
			}
		}
	}

	// EGRESS validates the endpoint policy and resolved addresses with the
	// same rules as the S3 client's safe dialer, without dialing refused
	// addresses.
	egressFinding := okFinding(findingEgress, "endpoint policy and resolved addresses are permitted")
	endpointRaw := lookup(settings.EnvMirrorS3Endpoint)
	if endpointRaw == "" {
		egressFinding = errorFinding(findingEgress, "endpoint is not configured",
			"set MC_MIRROR_S3_ENDPOINT to the HTTPS S3 endpoint (loopback HTTP only for tests)")
	} else if err := s3.ValidateEndpoint(ctx, endpointRaw); err != nil {
		egressFinding = errorFinding(findingEgress, err.Error(),
			"use an HTTPS endpoint (loopback HTTP only for tests) with no userinfo/query/fragment that resolves only to permitted addresses")
	}

	findings := []Finding{configFinding, egressFinding}
	configOK := settingsErr == nil && credsOK
	egressOK := egressFinding.Status == statusOK
	if !configOK || !egressOK {
		reason := "not checked: configuration or egress policy failed"
		findings = append(findings,
			errorFinding(findingReachable, reason, "fix CONFIG and EGRESS findings first"),
			errorFinding(findingBucket, reason, "fix CONFIG and EGRESS findings first"),
		)
		return findings, 1
	}

	client, newErr := s3.New(s3.Config{
		Endpoint:    cfg.Endpoint,
		Region:      cfg.Region,
		Bucket:      cfg.Bucket,
		Prefix:      cfg.Prefix,
		PathStyle:   cfg.PathStyle,
		Credentials: source,
	})
	if destroy != nil {
		destroy()
		destroy = nil
	}
	if newErr != nil {
		findings[0] = errorFinding(findingConfig, "S3 client configuration rejected", "fix the mirror S3 settings (region, bucket, prefix, path style)")
		reason := "not checked: configuration failed"
		findings = append(findings,
			errorFinding(findingReachable, reason, "fix the CONFIG finding first"),
			errorFinding(findingBucket, reason, "fix the CONFIG finding first"),
		)
		return findings, 1
	}
	defer func() { _ = client.Close() }()

	versioning, verr := client.GetBucketVersioning(ctx)
	if verr != nil {
		ev := "GetBucketVersioning failed"
		var se *s3.Error
		if errors.As(verr, &se) {
			ev = se.Error()
		}
		findings = append(findings,
			errorFinding(findingReachable, ev, "check the read-only credentials, bucket name, endpoint and network egress"),
			errorFinding(findingBucket, "not checked: bucket configuration is unreadable", "fix the REACHABLE finding first"),
		)
		return findings, 1
	}
	lock, lerr := client.GetBucketObjectLockConfiguration(ctx)
	if lerr != nil {
		ev := "GetBucketObjectLockConfiguration failed"
		var se *s3.Error
		if errors.As(lerr, &se) {
			ev = se.Error()
		}
		findings = append(findings,
			errorFinding(findingReachable, ev, "check the read-only credentials, bucket name, endpoint and network egress"),
			errorFinding(findingBucket, "not checked: object-lock configuration is unreadable", "fix the REACHABLE finding first"),
		)
		return findings, 1
	}
	findings = append(findings, okFinding(findingReachable, "GetBucketVersioning and GetBucketObjectLockConfiguration succeeded"))
	state := verify.BucketState{
		Versioning:        versioning,
		ObjectLockEnabled: lock.ObjectLockEnabled,
		DefaultRetention:  lock.DefaultRetention,
	}
	if problems := state.Problems(); len(problems) > 0 {
		findings = append(findings, errorFinding(findingBucket, strings.Join(problems, "; "),
			"enable bucket versioning and object lock with bucket default retention Compliance mode (365 days recommended; positive Days xor Years)"))
		return findings, 1
	}
	findings = append(findings, okFinding(findingBucket, "versioning Enabled, object lock Enabled, default retention Compliance with positive Days xor Years"))
	return findings, 0
}
