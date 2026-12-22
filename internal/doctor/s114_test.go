package doctor_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

type docBundleSource struct{ bundle *secrets.Bundle }

func (s *docBundleSource) Credentials() (s3.Credentials, error) {
	if s == nil || s.bundle == nil {
		return s3.Credentials{}, errors.New("mirror-read credentials are unavailable")
	}
	ak, err := s.bundle.Bytes(secrets.MirrorReadS3AccessKeyID)
	if err != nil {
		return s3.Credentials{}, fmt.Errorf("mirror-read access key unavailable: %w", secrets.ErrMissingKey)
	}
	defer clear(ak)
	sk, err := s.bundle.Bytes(secrets.MirrorReadS3SecretAccessKey)
	if err != nil {
		return s3.Credentials{}, fmt.Errorf("mirror-read secret unavailable: %w", secrets.ErrMissingKey)
	}
	defer clear(sk)
	return s3.NewCredentials(string(ak), sk, nil), nil
}

func docLoadRead(secretsDir, identityFile string) (s3.CredentialsSource, func(), error) {
	if secretsDir == "" || identityFile == "" {
		return nil, nil, errors.New("mirror-read paths required")
	}
	ids, err := secrets.LoadIdentityFile(identityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror-read age identity: %w", err)
	}
	bundle, err := sopsage.Load(secretsDir, secrets.MirrorRead, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror-read secrets: %w", err)
	}
	src := &docBundleSource{bundle: bundle}
	probe, err := src.Credentials()
	if err != nil {
		bundle.Destroy()
		return nil, nil, fmt.Errorf("load mirror-read credentials: %w", err)
	}
	probe.Clear()
	return src, bundle.Destroy, nil
}

const (
	docBucket      = "mirror-bucket"
	docRegion      = "us-east-1"
	docReadKey     = "DOC_READ_KEY_CANARY"
	docReadSecret  = "DOC_READ_SECRET_CANARY"
	docAdminKey    = "DOC_ADMIN_KEY"
	docAdminSecret = "DOC_ADMIN_SECRET_CANARY"
)

type docEnv struct {
	fake *s3fake.Server
	dir  string
	id   string
}

func newDocEnv(t *testing.T, bucket s3fake.Bucket) *docEnv {
	t.Helper()
	fake, err := s3fake.NewServer(s3fake.Config{
		Region:  docRegion,
		Buckets: []s3fake.Bucket{bucket},
		Identities: []s3fake.Identity{
			{AccessKeyID: docReadKey, SecretAccessKey: docReadSecret, Role: s3fake.RoleMirrorRead},
			{AccessKeyID: docAdminKey, SecretAccessKey: docAdminSecret, Role: s3fake.RoleAdmin},
		},
	})
	if err != nil {
		t.Fatalf("s3fake.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	dir := filepath.Join(t.TempDir(), "secrets")
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)
	if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(docReadKey)); err != nil {
		t.Fatal(err)
	}
	if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3SecretAccessKey, []byte(docReadSecret)); err != nil {
		t.Fatal(err)
	}
	return &docEnv{fake: fake, dir: dir, id: id.Path}
}

func clearMirrorEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		settings.EnvMirrorS3Endpoint, settings.EnvMirrorS3Region, settings.EnvMirrorS3Bucket,
		settings.EnvMirrorS3Prefix, settings.EnvMirrorS3PathStyle,
	} {
		t.Setenv(name, "")
	}
}

func (e *docEnv) setEnv(t *testing.T) {
	t.Helper()
	t.Setenv(settings.EnvMirrorS3Endpoint, e.fake.URL())
	t.Setenv(settings.EnvMirrorS3Region, docRegion)
	t.Setenv(settings.EnvMirrorS3Bucket, docBucket)
	t.Setenv(settings.EnvMirrorS3Prefix, "")
	t.Setenv(settings.EnvMirrorS3PathStyle, "true")
}

func docRun(t *testing.T, args []string, loader doctor.MirrorReadLoader) (int, string, string, doctor.HostReport) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := doctor.RunHost(context.Background(), args, &out, &errOut, loader)
	var rep doctor.HostReport
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("doctor output not JSON: %v\n%s", err, out.String())
		}
	}
	return code, out.String(), errOut.String(), rep
}

func findingByID(rep doctor.HostReport, id string) doctor.Finding {
	for _, f := range rep.Findings {
		if f.ID == id {
			return f
		}
	}
	return doctor.Finding{}
}

func assertSortedHostFindings(t *testing.T, rep doctor.HostReport) {
	t.Helper()
	if rep.Schema != doctor.HostSchema {
		t.Errorf("schema = %q, want %q", rep.Schema, doctor.HostSchema)
	}
	wantIDs := []string{"BUCKET", "CONFIG", "EGRESS", "REACHABLE"}
	if len(rep.Findings) != len(wantIDs) {
		t.Fatalf("findings = %+v, want ids %v", rep.Findings, wantIDs)
	}
	for i, id := range wantIDs {
		f := rep.Findings[i]
		if f.ID != id || f.Scope != "host" || f.Expected == "" {
			t.Errorf("finding[%d] = %+v, want id %s scope host with expected text", i, f, id)
		}
		if f.Status != "ok" && f.Status != "error" {
			t.Errorf("finding %s status = %q", id, f.Status)
		}
	}
}

func assertDocNoLeak(t *testing.T, out string, extra ...string) {
	t.Helper()
	for _, canary := range append([]string{docReadKey, docReadSecret, docAdminSecret}, extra...) {
		if strings.Contains(out, canary) {
			t.Errorf("doctor output leaked %q: %s", canary, out)
		}
	}
}

func healthyDocBucket() s3fake.Bucket {
	return s3fake.Bucket{
		Name: docBucket, Versioning: true, ObjectLock: true,
		DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
	}
}

// S-114-6: doctor --host report, findings, exit codes and sanitization.
func TestS_114_6_DoctorHostNotConfiguredAndHealthy(t *testing.T) {
	t.Run("not configured optional exit 0 and no loader call", func(t *testing.T) {
		clearMirrorEnv(t)
		called := false
		loader := func(string, string) (s3.CredentialsSource, func(), error) {
			called = true
			return nil, nil, errors.New("must not be called")
		}
		code, out, errOut, rep := docRun(t, []string{"--host"}, loader)
		if code != 0 || errOut != "" || called {
			t.Errorf("not configured: code=%d err=%q loaderCalled=%v", code, errOut, called)
		}
		assertSortedHostFindings(t, rep)
		for _, f := range rep.Findings {
			if f.Status != "ok" || !strings.Contains(f.Evidence, "not configured (optional)") {
				t.Errorf("not configured finding = %+v", f)
			}
		}
		assertDocNoLeak(t, out)
	})

	t.Run("healthy fake all ok exit 0 read-only", func(t *testing.T) {
		env := newDocEnv(t, healthyDocBucket())
		env.setEnv(t)
		code, out, errOut, rep := docRun(t, []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, docLoadRead)
		if code != 0 || errOut != "" {
			t.Errorf("healthy: code=%d err=%q out=%s", code, errOut, out)
		}
		assertSortedHostFindings(t, rep)
		for _, f := range rep.Findings {
			if f.Status != "ok" {
				t.Errorf("healthy finding = %+v", f)
			}
		}
		if !strings.Contains(findingByID(rep, "BUCKET").Evidence, "versioning Enabled") {
			t.Errorf("bucket evidence = %q", findingByID(rep, "BUCKET").Evidence)
		}
		assertDocNoLeak(t, out+errOut)
		reqs := env.fake.Requests()
		if len(reqs) == 0 {
			t.Fatal("doctor made no S3 requests")
		}
		for _, r := range reqs {
			if r.Method != "GET" || (r.Operation != "GetBucketVersioning" && r.Operation != "GetBucketObjectLockConfiguration") {
				t.Errorf("doctor made non-read request: %+v", r)
			}
		}
	})
}

func TestS_114_6_DoctorHostConfigEgressReachableAndBucketFindings(t *testing.T) {
	t.Run("partial invalid settings and missing credentials are CONFIG errors", func(t *testing.T) {
		env := newDocEnv(t, healthyDocBucket())
		cases := []struct {
			name string
			args []string
			env  func(t *testing.T)
			want string
		}{
			{"only endpoint", []string{"--host"}, func(t *testing.T) {
				clearMirrorEnv(t)
				t.Setenv(settings.EnvMirrorS3Endpoint, env.fake.URL())
			}, ""},
			{"invalid path style", []string{"--host"}, func(t *testing.T) {
				env.setEnv(t)
				t.Setenv(settings.EnvMirrorS3PathStyle, "nope")
			}, "MC_MIRROR_S3_PATH_STYLE"},
			{"missing secret flags", []string{"--host"}, func(t *testing.T) {
				env.setEnv(t)
			}, "mirror-read credential paths are missing"},
			{"missing mirror-read file", []string{"--host", "--secrets-dir", filepath.Join(t.TempDir(), "missing"), "--age-identity-file", env.id}, func(t *testing.T) {
				env.setEnv(t)
			}, "missing or invalid"},
			{"flags without settings", []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, func(t *testing.T) {
				clearMirrorEnv(t)
			}, "MC_MIRROR_S3_ENDPOINT"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tc.env(t)
				code, out, _, rep := docRun(t, tc.args, docLoadRead)
				if code != 1 {
					t.Errorf("code = %d, want 1", code)
				}
				assertSortedHostFindings(t, rep)
				f := findingByID(rep, "CONFIG")
				if f.Status != "error" || (tc.want != "" && !strings.Contains(f.Evidence, tc.want)) {
					t.Errorf("CONFIG finding = %+v, want evidence %q", f, tc.want)
				}
				if findingByID(rep, "REACHABLE").Status != "error" || findingByID(rep, "BUCKET").Status != "error" {
					t.Errorf("dependent findings should not be ok: %+v", rep.Findings)
				}
				assertDocNoLeak(t, out)
			})
		}
	})

	t.Run("disallowed endpoints are EGRESS errors without dialing", func(t *testing.T) {
		env := newDocEnv(t, healthyDocBucket())
		for _, endpoint := range []string{
			"http://example.com",
			"http://169.254.169.254",
			"https://169.254.169.254",
			"https://metadata.google.internal",
			"https://user:pass@example.com",
			"https://example.com/path",
			"https://example.com?query=1",
		} {
			t.Run(endpoint, func(t *testing.T) {
				env.setEnv(t)
				t.Setenv(settings.EnvMirrorS3Endpoint, endpoint)
				before := env.fake.RequestCount()
				code, out, _, rep := docRun(t, []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, docLoadRead)
				if code != 1 {
					t.Errorf("code = %d, want 1", code)
				}
				if findingByID(rep, "CONFIG").Status != "ok" {
					t.Errorf("CONFIG should be ok: %+v", findingByID(rep, "CONFIG"))
				}
				if f := findingByID(rep, "EGRESS"); f.Status != "error" || f.Evidence == "" {
					t.Errorf("EGRESS = %+v", f)
				}
				if findingByID(rep, "REACHABLE").Status != "error" || findingByID(rep, "BUCKET").Status != "error" {
					t.Errorf("findings = %+v", rep.Findings)
				}
				if env.fake.RequestCount() != before {
					t.Error("doctor dialed the fake S3 despite the refused endpoint")
				}
				assertDocNoLeak(t, out, "pass")
			})
		}
	})

	t.Run("unreachable or auth error is REACHABLE error", func(t *testing.T) {
		env := newDocEnv(t, healthyDocBucket())
		env.setEnv(t)
		env.fake.Inject("GetBucketVersioning", s3fake.Failure{Status: 403, Code: "AccessDenied"})
		code, out, _, rep := docRun(t, []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, docLoadRead)
		if code != 1 {
			t.Errorf("code = %d, want 1", code)
		}
		f := findingByID(rep, "REACHABLE")
		if f.Status != "error" || !strings.Contains(f.Evidence, "AccessDenied") || !strings.Contains(f.Evidence, "status=403") {
			t.Errorf("REACHABLE = %+v", f)
		}
		if findingByID(rep, "BUCKET").Status != "error" {
			t.Errorf("BUCKET should be error when unreadable: %+v", rep.Findings)
		}
		if strings.Contains(out, "injected") {
			t.Errorf("output leaked provider message: %s", out)
		}
		assertDocNoLeak(t, out)
		// Wrong credentials also fail reachability sanitized.
		dir := filepath.Join(t.TempDir(), "bad")
		id := sopsagetest.NewIdentity(t)
		badKey := "DOC_WRONG_KEY_CANARY"
		badSecret := "DOC_WRONG_SECRET_CANARY"
		sealer := sopsagetest.Sealer(dir, id)
		if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(badKey)); err != nil {
			t.Fatal(err)
		}
		if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3SecretAccessKey, []byte(badSecret)); err != nil {
			t.Fatal(err)
		}
		code, out, _, rep = docRun(t, []string{"--host", "--secrets-dir", dir, "--age-identity-file", id.Path}, docLoadRead)
		if code != 1 || findingByID(rep, "REACHABLE").Status != "error" {
			t.Errorf("wrong creds code=%d rep=%+v", code, rep.Findings)
		}
		assertDocNoLeak(t, out, badKey, badSecret)
	})

	t.Run("bucket prerequisite findings", func(t *testing.T) {
		cases := []struct {
			name   string
			bucket s3fake.Bucket
			want   string
		}{
			{"versioning disabled", s3fake.Bucket{Name: docBucket, Versioning: false, ObjectLock: true, DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365}}, "versioning is not enabled"},
			{"object lock disabled", s3fake.Bucket{Name: docBucket, Versioning: true, ObjectLock: false}, "object lock is not enabled"},
			{"governance", s3fake.Bucket{Name: docBucket, Versioning: true, ObjectLock: true, DefaultRetention: &s3fake.Retention{Mode: "GOVERNANCE", Days: 365}}, "not Compliance mode"},
			{"missing retention", s3fake.Bucket{Name: docBucket, Versioning: true, ObjectLock: true}, "default object-lock retention is missing"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newDocEnv(t, tc.bucket)
				env.setEnv(t)
				code, out, _, rep := docRun(t, []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, docLoadRead)
				if code != 1 {
					t.Errorf("code = %d, want 1", code)
				}
				for _, id := range []string{"CONFIG", "EGRESS", "REACHABLE"} {
					if f := findingByID(rep, id); f.Status != "ok" {
						t.Errorf("%s = %+v, want ok", id, f)
					}
				}
				f := findingByID(rep, "BUCKET")
				if f.Status != "error" || !strings.Contains(f.Evidence, tc.want) {
					t.Errorf("BUCKET = %+v, want evidence containing %q", f, tc.want)
				}
				assertDocNoLeak(t, out)
			})
		}
	})

	t.Run("object lock 404 is BUCKET missing object lock, not REACHABLE error", func(t *testing.T) {
		env := newDocEnv(t, s3fake.Bucket{
			Name: docBucket, Versioning: true, ObjectLock: false, ObjectLockNotFound: true,
		})
		env.setEnv(t)
		code, out, errOut, rep := docRun(t, []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, docLoadRead)
		if code != 1 || errOut != "" {
			t.Errorf("code=%d err=%q out=%s", code, errOut, out)
		}
		for _, id := range []string{"CONFIG", "EGRESS", "REACHABLE"} {
			if f := findingByID(rep, id); f.Status != "ok" {
				t.Errorf("%s = %+v, want ok", id, f)
			}
		}
		b := findingByID(rep, "BUCKET")
		if b.Status != "error" || !strings.Contains(b.Evidence, "object lock is not enabled") || strings.Contains(b.Evidence, "unreadable") {
			t.Errorf("BUCKET = %+v, want object lock not enabled and not unreadable", b)
		}
		assertDocNoLeak(t, out)
	})

	t.Run("object lock 403 remains REACHABLE error", func(t *testing.T) {
		env := newDocEnv(t, healthyDocBucket())
		env.setEnv(t)
		env.fake.Inject("GetBucketObjectLockConfiguration", s3fake.Failure{Status: 403, Code: "AccessDenied"})
		code, out, _, rep := docRun(t, []string{"--host", "--secrets-dir", env.dir, "--age-identity-file", env.id}, docLoadRead)
		if code != 1 {
			t.Errorf("code = %d, want 1", code)
		}
		r := findingByID(rep, "REACHABLE")
		if r.Status != "error" || !strings.Contains(r.Evidence, "AccessDenied") {
			t.Errorf("REACHABLE = %+v, want auth error", r)
		}
		if b := findingByID(rep, "BUCKET"); b.Status != "error" {
			t.Errorf("BUCKET = %+v, want error", b)
		}
		assertDocNoLeak(t, out)
	})

	t.Run("usage errors exit 2", func(t *testing.T) {
		clearMirrorEnv(t)
		for _, args := range [][]string{
			{"--host", "--secrets-dir", "x"},
			{"--secrets-dir", "x", "--age-identity-file", "y"},
			{"--host", "--bogus"},
			{"--host", "extra"},
			{"--host=false"},
		} {
			var out, errOut bytes.Buffer
			code := doctor.RunHost(context.Background(), args, &out, &errOut, docLoadRead)
			if code != 2 || out.Len() != 0 || errOut.Len() == 0 {
				t.Errorf("args %v: code=%d stdout=%q stderr=%q, want exit2", args, code, out.String(), errOut.String())
			}
		}
	})

	_ = os.Getenv
}
