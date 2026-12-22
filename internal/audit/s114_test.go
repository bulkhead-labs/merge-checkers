package audit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

// S-114-1: mirror CLI usage/settings/secrets/bucket prerequisites and sanitized output.
func TestS_114_1_MirrorVerifyUsageSettingsSecretsAndBucketPrerequisites(t *testing.T) {
	ctx := context.Background()
	withoutPGPASSWORD(t)

	t.Run("no-flag audit unchanged and mirror flags gated", func(t *testing.T) {
		env := newS114Env(t, "")
		env.configure(t)
		env.appendEvents(t, ctx, "acme", 2)
		cases := []struct {
			name string
			args []string
			want string
		}{
			{"secrets flag without mirror", []string{"--dsn", env.db.DSN, "--secrets-dir", "x"}, "only valid with --mirror"},
			{"identity flag without mirror", []string{"--dsn", env.db.DSN, "--age-identity-file", "x"}, "only valid with --mirror"},
			{"mirror missing both flags", []string{"--mirror", "--dsn", env.db.DSN}, "required with --mirror"},
			{"mirror only secrets dir", []string{"--mirror", "--secrets-dir", "x"}, "must be set together"},
			{"mirror only identity", []string{"--mirror", "--age-identity-file", "x"}, "must be set together"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := env.runAudit(t, ctx, tc.args...)
				if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
					t.Errorf("code=%d stdout=%q stderr=%q want exit2 and %q", code, stdout, stderr, tc.want)
				}
				s114AssertNoLeak(t, stdout+stderr)
			})
		}
		// No-flag path remains OK with the same legacy output.
		code, stdout, stderr := env.runAudit(t, ctx, "--dsn", env.db.DSN, "--org", "acme")
		if code != 0 || stderr != "" || !strings.HasPrefix(stdout, `ok org="acme" events=2 head=`) || strings.Contains(stdout, "mirror_head") {
			t.Errorf("no-flag audit = code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("settings and credentials fail closed", func(t *testing.T) {
		env := newS114Env(t, "")
		env.appendEvents(t, ctx, "acme", 1)
		cases := []struct {
			name  string
			setup func(t *testing.T) []string
		}{
			{"missing endpoint", func(t *testing.T) []string {
				env.configure(t)
				t.Setenv(settings.EnvMirrorS3Endpoint, "")
				return env.mirrorArgs()
			}},
			{"missing region", func(t *testing.T) []string {
				env.configure(t)
				t.Setenv(settings.EnvMirrorS3Region, "")
				return env.mirrorArgs()
			}},
			{"missing bucket", func(t *testing.T) []string {
				env.configure(t)
				t.Setenv(settings.EnvMirrorS3Bucket, "")
				return env.mirrorArgs()
			}},
			{"invalid path style", func(t *testing.T) []string {
				env.configure(t)
				t.Setenv(settings.EnvMirrorS3PathStyle, "maybe")
				return env.mirrorArgs()
			}},
			{"invalid prefix", func(t *testing.T) []string {
				env.configure(t)
				t.Setenv(settings.EnvMirrorS3Prefix, "/bad")
				return env.mirrorArgs()
			}},
			{"wrong identity", func(t *testing.T) []string {
				env.configure(t)
				wrong := sopsagetest.NewIdentity(t)
				return env.mirrorArgs("--age-identity-file", wrong.Path)
			}},
			{"missing key in mirror-read", func(t *testing.T) []string {
				env.configure(t)
				dir := filepath.Join(t.TempDir(), "secrets")
				id := sopsagetest.NewIdentity(t)
				if err := sopsagetest.Sealer(dir, id).Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(s114ReadKey)); err != nil {
					t.Fatal(err)
				}
				return env.mirrorArgs("--secrets-dir", dir, "--age-identity-file", id.Path)
			}},
			{"only mirror.sops.yaml exists but not mirror-read", func(t *testing.T) []string {
				env.configure(t)
				dir := filepath.Join(t.TempDir(), "secrets")
				id := sopsagetest.NewIdentity(t)
				sealer := sopsagetest.Sealer(dir, id)
				if err := sealer.Set(secrets.Mirror, secrets.MirrorS3AccessKeyID, []byte(s114ReadKey)); err != nil {
					t.Fatal(err)
				}
				if err := sealer.Set(secrets.Mirror, secrets.MirrorS3SecretAccessKey, []byte(s114ReadSecret)); err != nil {
					t.Fatal(err)
				}
				return env.mirrorArgs("--secrets-dir", dir, "--age-identity-file", id.Path)
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				args := tc.setup(t)
				code, stdout, stderr := env.runAudit(t, ctx, args...)
				if code != 2 || stdout != "" || stderr == "" {
					t.Errorf("code=%d stdout=%q stderr=%q, want exit2 with sanitized stderr", code, stdout, stderr)
				}
				s114AssertNoLeak(t, stdout+stderr)
			})
		}
	})

	t.Run("bucket prerequisites", func(t *testing.T) {
		cases := []struct {
			name   string
			bucket s3fake.Bucket
		}{
			{"versioning disabled", s3fake.Bucket{Name: s114Bucket, Versioning: false, ObjectLock: true, DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365}}},
			{"object lock disabled", s3fake.Bucket{Name: s114Bucket, Versioning: true, ObjectLock: false}},
			{"object lock not found 404", s3fake.Bucket{Name: s114Bucket, Versioning: true, ObjectLock: false, ObjectLockNotFound: true}},
			{"governance retention", s3fake.Bucket{Name: s114Bucket, Versioning: true, ObjectLock: true, DefaultRetention: &s3fake.Retention{Mode: "GOVERNANCE", Days: 365}}},
			{"missing default retention", s3fake.Bucket{Name: s114Bucket, Versioning: true, ObjectLock: true}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newS114EnvWithBucket(t, "", tc.bucket)
				env.configure(t)
				env.appendEvents(t, ctx, "acme", 1)
				code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
				if code != 2 {
					t.Errorf("exit code = %d, want 2", code)
				}
				if stdout != "FAIL reason=mirror_bucket_prerequisite\n" {
					t.Errorf("stdout = %q", stdout)
				}
				if stderr != "" {
					t.Errorf("stderr = %q, want empty", stderr)
				}
				s114AssertNoLeak(t, stdout+stderr)
			})
		}
	})

	t.Run("database connect failure is exit 2", func(t *testing.T) {
		env := newS114Env(t, "")
		env.configure(t)
		env.appendEvents(t, ctx, "acme", 1)
		args := env.mirrorArgs()
		for i := range args {
			if args[i] == "--dsn" {
				args[i+1] = "host=/nonexistent user=nobody dbname=missing sslmode=disable"
			}
		}
		code, stdout, stderr := env.runAudit(t, ctx, args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "connect") {
			t.Errorf("code=%d stdout=%q stderr=%q, want connect exit2", code, stdout, stderr)
		}
		s114AssertNoLeak(t, stdout+stderr)
	})
}

// S-114-2: healthy multi-segment verification, orphan and exact duplicate warnings.
func TestS_114_2_MirrorVerifyHealthyAndWarnings(t *testing.T) {
	ctx := context.Background()
	t.Run("healthy multi-segment multi-org", func(t *testing.T) {
		env := newS114Env(t, "audit-healthy")
		env.configure(t)
		acme := env.appendEvents(t, ctx, "acme", 5)
		beta := env.appendEvents(t, ctx, "beta", 2)
		env.uploadMirror(t, ctx, "acme", acme, 2)
		env.uploadMirror(t, ctx, "beta", beta, 2)
		code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs()...)
		if code != 0 || stderr != "" {
			t.Fatalf("healthy verify = code %d stderr %q stdout %q", code, stderr, stdout)
		}
		wantAcme := `ok org="acme" events=5 head=` + s114HexHash(acme[4].Hash) + ` mirror_head=5:` + s114HexHash(acme[4].Hash)
		wantBeta := `ok org="beta" events=2 head=` + s114HexHash(beta[1].Hash) + ` mirror_head=2:` + s114HexHash(beta[1].Hash)
		lines := strings.Split(strings.TrimSpace(stdout), "\n")
		if len(lines) != 2 || lines[0] != wantAcme || lines[1] != wantBeta {
			t.Errorf("stdout lines = %q, want %q and %q", lines, wantAcme, wantBeta)
		}
		s114AssertNoLeak(t, stdout+stderr)

		code, stdout, stderr = env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
		if code != 0 || stderr != "" || strings.TrimSpace(stdout) != wantAcme {
			t.Errorf("--org verify = code %d stdout %q stderr %q", code, stdout, stderr)
		}
	})

	t.Run("orphan and duplicate warnings keep exit 0", func(t *testing.T) {
		env := newS114Env(t, "audit-warn")
		env.configure(t)
		evs := env.appendEvents(t, ctx, "acme", 4)
		segs := env.uploadMirror(t, ctx, "acme", evs, 2)
		// Orphan: a valid data object with no manifest/anchor.
		orphan := env.buildSegment(t, "acme", evs[:2], "000000000000000000000000000000ee", env.baseTime.Add(10*time.Second))
		env.put(t, ctx, orphan.m.ObjectKey, orphan.data)
		// Exact duplicate segment (same range/endpoints/rows, different segment id).
		dup := env.buildSegment(t, "acme", evs[:2], "000000000000000000000000000000aa", env.baseTime.Add(10*time.Second))
		env.uploadSegment(t, ctx, "acme", dup)
		_ = segs
		code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
		if code != 0 || stderr != "" {
			t.Fatalf("verify with warnings = code %d stdout %q stderr %q", code, stdout, stderr)
		}
		lines := strings.Split(strings.TrimSpace(stdout), "\n")
		if len(lines) != 3 {
			t.Fatalf("stdout lines = %q, want result plus two warnings", lines)
		}
		if !strings.HasPrefix(lines[0], `ok org="acme" events=4 head=`) || !strings.Contains(lines[0], " mirror_head=4:") {
			t.Errorf("result line = %q", lines[0])
		}
		wantOrphan := `WARN org="acme" mirror_orphan_object_key="` + orphan.m.ObjectKey + `"`
		wantDup := `WARN org="acme" mirror_duplicate_segment_key="` + dup.manifestKey + `"`
		if lines[1] != wantOrphan || lines[2] != wantDup {
			t.Errorf("warning lines = %q, want %q and %q", lines[1:], wantOrphan, wantDup)
		}
		s114AssertNoLeak(t, stdout+stderr)
	})
}

// S-114-3: closed reason codes, first_bad_seq, behind_by and exit semantics.
func TestS_114_3_MirrorVerifyReasonsAndTamper(t *testing.T) {
	ctx := context.Background()
	runCase := func(t *testing.T, expectCode int, wantLine string, setup func(t *testing.T, env *s114Env)) {
		t.Helper()
		env := newS114Env(t, "")
		env.configure(t)
		setup(t, env)
		code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
		if code != expectCode {
			t.Errorf("exit code = %d, want %d; stdout=%q stderr=%q", code, expectCode, stdout, stderr)
		}
		if strings.TrimSpace(stdout) != wantLine {
			t.Errorf("stdout = %q, want %q", stdout, wantLine)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty", stderr)
		}
		s114AssertNoLeak(t, stdout+stderr)
	}

	t.Run("behind", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=5 reason=mirror_behind behind_by=2`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 6)
			env.uploadMirror(t, ctx, "acme", evs[:4], 2)
		})
	})

	t.Run("ahead", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=5 reason=mirror_ahead`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 6)
			env.uploadMirror(t, ctx, "acme", evs, 2)
			s114TruncatePostgres(t, ctx, env.admin, "acme", 4)
		})
	})

	t.Run("head diverged", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=3 reason=head_diverged`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 4)
			env.uploadMirror(t, ctx, "acme", evs, 2)
			s114RewriteFrom(t, ctx, env.admin, "acme", 3, map[string]any{"i": 99, "note": "rewritten"})
		})
	})

	t.Run("gap", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=3 reason=mirror_gap`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 6)
			s1 := env.buildSegment(t, "acme", evs[0:2], "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			s3 := env.buildSegment(t, "acme", evs[4:6], "00000000000000000000000000000003", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s1)
			env.uploadSegment(t, ctx, "acme", s3)
		})
	})

	t.Run("truncated start", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_truncated`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 6)
			s2 := env.buildSegment(t, "acme", evs[2:4], "00000000000000000000000000000002", env.baseTime.Add(10*time.Second))
			s3 := env.buildSegment(t, "acme", evs[4:6], "00000000000000000000000000000003", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s2)
			env.uploadSegment(t, ctx, "acme", s3)
		})
	})

	t.Run("truncated tail from anchor", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=5 reason=mirror_truncated`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 6)
			s1 := env.buildSegment(t, "acme", evs[0:2], "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			s2 := env.buildSegment(t, "acme", evs[2:4], "00000000000000000000000000000002", env.baseTime.Add(10*time.Second))
			tail := env.buildSegment(t, "acme", evs[4:6], "00000000000000000000000000000003", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s1)
			env.uploadSegment(t, ctx, "acme", s2)
			env.put(t, ctx, tail.anchorKey, tail.ab)
		})
	})

	t.Run("reordered overlap", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=2 reason=mirror_reordered`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 4)
			s1 := env.buildSegment(t, "acme", evs[0:2], "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			s2 := env.buildSegment(t, "acme", evs[1:3], "00000000000000000000000000000002", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s1)
			env.uploadSegment(t, ctx, "acme", s2)
		})
	})

	t.Run("reordered row order", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=2 reason=mirror_reordered`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			at0 := env.baseTime
			at1 := env.baseTime.Add(time.Microsecond)
			row2 := s114RawRow{Org: "acme", Seq: 2, At: at1, Type: "fixture.added", Actor: "tester", Subject: "s-2",
				Writer: "mc_app", PrevHash: s114HexHash(evs[0].Hash), Hash: s114HexHash(evs[1].Hash), Body: evs[1].Body}
			row1 := s114RawRow{Org: "acme", Seq: 1, At: at0, Type: "fixture.added", Actor: "tester", Subject: "s-1",
				Writer: "mc_app", PrevHash: format.GenesisHashHex, Hash: s114HexHash(evs[0].Hash), Body: evs[0].Body}
			env.uploadRawSegment(t, "acme", s114RawSegID, 1, 2, format.GenesisHashHex, s114HexHash(evs[1].Hash), at0, at1, []s114RawRow{row2, row1})
		})
	})

	t.Run("missing object", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=3 reason=mirror_missing_object`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 4)
			s1 := env.buildSegment(t, "acme", evs[0:2], "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			s2 := env.buildSegment(t, "acme", evs[2:4], "00000000000000000000000000000002", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s1)
			env.put(t, ctx, s2.manifestKey, s2.mb)
			env.put(t, ctx, s2.anchorKey, s2.ab)
		})
	})

	t.Run("manifest invalid", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_manifest_invalid`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.put(t, ctx, s.m.ObjectKey, s.data)
			env.put(t, ctx, s.anchorKey, s.ab)
			env.put(t, ctx, s.manifestKey, append(append([]byte(nil), s.mb...), ' '))
		})
	})

	t.Run("anchor missing", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_anchor_missing`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.put(t, ctx, s.m.ObjectKey, s.data)
			env.put(t, ctx, s.manifestKey, s.mb)
		})
	})

	t.Run("anchor listed but 404 missing", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_anchor_missing`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s)
			// First GetObject (manifest) succeeds via a no-op failure; the
			// second (listed anchor) returns 404 NoSuchKey.
			env.fake.Inject("GetObject", s3fake.Failure{}, s3fake.Failure{Status: 404, Code: "NoSuchKey"})
		})
	})

	t.Run("anchor invalid", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_anchor_invalid`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.put(t, ctx, s.m.ObjectKey, s.data)
			env.put(t, ctx, s.manifestKey, s.mb)
			env.put(t, ctx, s.anchorKey, append(append([]byte(nil), s.ab...), ' '))
		})
	})

	t.Run("anchor disagrees with manifest", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_anchor_invalid`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.put(t, ctx, s.m.ObjectKey, s.data)
			env.put(t, ctx, s.manifestKey, s.mb)
			bad := s.anchor
			bad.SealedAt = env.baseTime.Add(20 * time.Second).UTC().Format(format.AtLayout)
			b, err := bad.CanonicalBytes()
			if err != nil {
				t.Fatal(err)
			}
			env.put(t, ctx, s.anchorKey, b)
		})
	})

	t.Run("object hash mismatch", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_object_hash_mismatch`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s)
			if !env.fake.CorruptObject(s.m.ObjectKey, func(b []byte) []byte {
				cp := append([]byte(nil), b...)
				cp[len(cp)-1] ^= 1
				return cp
			}) {
				t.Fatal("corrupt object failed")
			}
		})
	})

	t.Run("object invalid", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_object_invalid`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			stub := []byte("not-a-parquet-object")
			at0, _ := time.Parse(events.AtLayout, evs[0].At)
			at1, _ := time.Parse(events.AtLayout, evs[1].At)
			sum := format.Summary{
				Org: "acme", SegmentID: "00000000000000000000000000000001", FirstSeq: 1, LastSeq: 2, Count: 2,
				FirstPrevHash: format.GenesisHashHex, LastHash: s114HexHash(evs[1].Hash),
				FirstAt: at0, LastAt: at1,
			}
			sha := sha256.Sum256(stub)
			m, err := format.BuildManifest(sum, int64(len(stub)), hex.EncodeToString(sha[:]), "mc 0.1.0", env.baseTime.Add(10*time.Second), env.prefix)
			if err != nil {
				t.Fatalf("BuildManifest stub: %v", err)
			}
			mb, _ := m.CanonicalBytes()
			a, err := format.BuildAnchor(m, env.prefix)
			if err != nil {
				t.Fatal(err)
			}
			ab, _ := a.CanonicalBytes()
			layout := format.KeyLayout{Prefix: env.prefix}
			p, _ := layout.ParseKey(m.ObjectKey)
			manifestKey, _ := layout.ManifestKey("acme", m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
			anchorKey, _ := layout.AnchorKey("acme", m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
			env.put(t, ctx, m.ObjectKey, stub)
			env.put(t, ctx, manifestKey, mb)
			env.put(t, ctx, anchorKey, ab)
		})
	})

	t.Run("object footer range mismatch", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_object_invalid`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 2)
			full := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			at0, _ := time.Parse(events.AtLayout, evs[0].At)
			sum := format.Summary{
				Org: "acme", SegmentID: "00000000000000000000000000000001",
				FirstSeq: 1, LastSeq: 1, Count: 1,
				FirstPrevHash: format.GenesisHashHex, LastHash: s114HexHash(evs[0].Hash),
				FirstAt: at0, LastAt: at0,
			}
			sha := sha256.Sum256(full.data)
			m, err := format.BuildManifest(sum, int64(len(full.data)), hex.EncodeToString(sha[:]), "mc 0.1.0", env.baseTime.Add(10*time.Second), env.prefix)
			if err != nil {
				t.Fatalf("BuildManifest footer mismatch: %v", err)
			}
			mb, _ := m.CanonicalBytes()
			a, err := format.BuildAnchor(m, env.prefix)
			if err != nil {
				t.Fatal(err)
			}
			ab, _ := a.CanonicalBytes()
			layout := format.KeyLayout{Prefix: env.prefix}
			p, _ := layout.ParseKey(m.ObjectKey)
			manifestKey, _ := layout.ManifestKey("acme", m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
			anchorKey, _ := layout.AnchorKey("acme", m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
			env.put(t, ctx, m.ObjectKey, full.data)
			env.put(t, ctx, manifestKey, mb)
			env.put(t, ctx, anchorKey, ab)
		})
	})

	t.Run("body invalid", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=1 reason=mirror_body_invalid`, func(t *testing.T, env *s114Env) {
			env.appendEvents(t, ctx, "acme", 1)
			at := env.baseTime
			body := []byte("not-canonical-json")
			var zero [32]byte
			hash := events.Hash(zero, body)
			row := s114RawRow{
				Org: "acme", Seq: 1, At: at, Type: "fixture.added", Actor: "tester", Subject: "s-1",
				Writer: "mc_app", PrevHash: format.GenesisHashHex, Hash: s114HexHash(hash), Body: body,
			}
			env.uploadRawSegment(t, "acme", s114RawSegID, 1, 1, format.GenesisHashHex, s114HexHash(hash), at, at, []s114RawRow{row})
		})
	})

	t.Run("chain mismatch", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=3 reason=mirror_chain_mismatch`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 4)
			s1 := env.buildSegment(t, "acme", evs[0:2], "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s1)
			var wrongPrev [32]byte
			wrongPrev[0] = 0xaa
			wrongPrev[31] = 0xbb
			mod := events.Event{
				Envelope: evs[2].Envelope,
				Body:     evs[2].Body,
				PrevHash: wrongPrev,
				Hash:     events.Hash(wrongPrev, evs[2].Body),
			}
			s2 := env.buildSegment(t, "acme", []events.Event{mod}, "00000000000000000000000000000002", env.baseTime.Add(10*time.Second))
			env.uploadSegment(t, ctx, "acme", s2)
		})
	})

	t.Run("postgres existing failure still reported", func(t *testing.T) {
		runCase(t, 1, `FAIL org="acme" first_bad_seq=3 reason=hash_mismatch`, func(t *testing.T, env *s114Env) {
			evs := env.appendEvents(t, ctx, "acme", 4)
			env.uploadMirror(t, ctx, "acme", evs, 2)
			s114DisableTriggers(t, ctx, env.admin)
			var body []byte
			if err := env.admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id='acme' AND seq=3`).Scan(&body); err != nil {
				t.Fatal(err)
			}
			body[len(body)-1] ^= 1
			if _, err := env.admin.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id='acme' AND seq=3`, body); err != nil {
				t.Fatal(err)
			}
		})
	})
}

// S-114-4: unreachable/injected S3 failures, oversize/corrupted responses, no bypass/leaks.
func TestS_114_4_MirrorVerifyFailuresNoBypassAndNoLeaks(t *testing.T) {
	ctx := context.Background()

	t.Run("unreachable endpoint exit 2", func(t *testing.T) {
		env := newS114Env(t, "")
		env.configure(t)
		env.appendEvents(t, ctx, "acme", 1)
		_ = env.fake.Close()
		code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("unreachable code=%d stdout=%q stderr=%q, want exit2", code, stdout, stderr)
		}
		s114AssertNoLeak(t, stdout+stderr)
	})

	for _, tc := range []struct {
		name string
		op   string
		fail s3fake.Failure
		exit int
	}{
		{"list 403", "ListObjectsV2", s3fake.Failure{Status: 403, Code: "AccessDenied"}, 2},
		{"get 503", "GetObject", s3fake.Failure{Status: 503, Code: "SlowDown"}, 2},
		{"malformed list XML", "ListObjectsV2", s3fake.Failure{MalformedXML: true}, 2},
		{"object lock 403", "GetBucketObjectLockConfiguration", s3fake.Failure{Status: 403, Code: "AccessDenied"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newS114Env(t, "")
			env.configure(t)
			evs := env.appendEvents(t, ctx, "acme", 2)
			env.uploadMirror(t, ctx, "acme", evs, 2)
			env.fake.Inject(tc.op, tc.fail)
			code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
			if code != tc.exit {
				t.Errorf("exit code = %d, want %d; stdout=%q stderr=%q", code, tc.exit, stdout, stderr)
			}
			if stdout != "" || stderr == "" {
				t.Errorf("stdout=%q stderr=%q, want sanitized stderr", stdout, stderr)
			}
			s114AssertNoLeak(t, stdout+stderr)
		})
	}

	t.Run("oversize manifest is invalid not OK", func(t *testing.T) {
		env := newS114Env(t, "")
		env.configure(t)
		evs := env.appendEvents(t, ctx, "acme", 2)
		s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
		env.put(t, ctx, s.m.ObjectKey, s.data)
		env.put(t, ctx, s.anchorKey, s.ab)
		env.put(t, ctx, s.manifestKey, bytes.Repeat([]byte{'x'}, format.MaxManifestBytes+10))
		code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
		want := `FAIL org="acme" first_bad_seq=1 reason=mirror_manifest_invalid`
		if code != 1 || strings.TrimSpace(stdout) != want || stderr != "" {
			t.Errorf("oversize manifest code=%d stdout=%q stderr=%q want %q", code, stdout, stderr, want)
		}
		s114AssertNoLeak(t, stdout+stderr)
	})

	t.Run("invalid listed keys in all prefixes exit 2", func(t *testing.T) {
		orgSHA, err := format.OrgSHA256("acme")
		if err != nil {
			t.Fatal(err)
		}
		root := "v1/orgs/" + orgSHA + "/"
		for _, tc := range []struct {
			name string
			key  string
		}{
			{"segments malformed", root + "segments/not-a-segment.parquet"},
			{"manifests malformed", root + "manifests/not-a-manifest.json"},
			{"anchors malformed", root + "anchors/not-an-anchor.json"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newS114Env(t, "")
				env.configure(t)
				evs := env.appendEvents(t, ctx, "acme", 2)
				env.uploadMirror(t, ctx, "acme", evs, 2)
				env.put(t, ctx, tc.key, []byte("invalid listed key"))
				code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
				if code != 2 || stdout != "" || stderr == "" {
					t.Errorf("invalid listed key %q: code=%d stdout=%q stderr=%q, want exit2 sanitized stderr", tc.key, code, stdout, stderr)
				}
				s114AssertNoLeak(t, stdout+stderr)
			})
		}
	})

	t.Run("no bypass flag or env skip", func(t *testing.T) {
		env := newS114Env(t, "")
		env.configure(t)
		evs := env.appendEvents(t, ctx, "acme", 2)
		s := env.buildSegment(t, "acme", evs, "00000000000000000000000000000001", env.baseTime.Add(10*time.Second))
		env.uploadSegment(t, ctx, "acme", s)
		env.fake.CorruptObject(s.m.ObjectKey, func(b []byte) []byte {
			cp := append([]byte(nil), b...)
			cp[0] ^= 1
			return cp
		})
		t.Setenv("MC_MIRROR_SKIP_VERIFY", "1")
		t.Setenv("MC_AUDIT_SKIP_MIRROR", "1")
		code, stdout, stderr := env.runAudit(t, ctx, env.mirrorArgs("--org", "acme")...)
		if code != 1 || !strings.Contains(stdout, "reason=mirror_object_hash_mismatch") || stderr != "" {
			t.Errorf("tamper with skip env code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		code, stdout, stderr = env.runAudit(t, ctx, env.mirrorArgs("--org", "acme", "--skip-verify")...)
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("unknown flag code=%d stdout=%q stderr=%q, want exit2", code, stdout, stderr)
		}
		s114AssertNoLeak(t, stdout+stderr)
	})

	t.Run("auth failure sanitized no credential leak", func(t *testing.T) {
		env := newS114Env(t, "")
		env.configure(t)
		env.appendEvents(t, ctx, "acme", 1)
		dir := filepath.Join(t.TempDir(), "secrets")
		badKey := "WRONG_READ_KEY_CANARY"
		badSecret := "WRONG_READ_SECRET_CANARY"
		idPath := s114SealRead(t, dir, badKey, badSecret, "")
		if err := os.WriteFile(filepath.Join(dir, "mirror.sops.yaml"), []byte(s114MirrorDecoy), 0o600); err != nil {
			t.Fatal(err)
		}
		args := env.mirrorArgs("--org", "acme")
		for i := range args {
			if args[i] == "--secrets-dir" {
				args[i+1] = dir
			}
			if args[i] == "--age-identity-file" {
				args[i+1] = idPath
			}
		}
		code, stdout, stderr := env.runAudit(t, ctx, args...)
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("auth failure code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		for _, canary := range []string{badKey, badSecret} {
			if strings.Contains(stderr, canary) {
				t.Errorf("stderr leaked %q: %q", canary, stderr)
			}
		}
		s114AssertNoLeak(t, stdout+stderr)
	})
}
