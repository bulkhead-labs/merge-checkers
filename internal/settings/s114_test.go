package settings

import (
	"strings"
	"testing"
	"time"
)

// S-114-5: MC_MIRROR_ALERT_* defaults/bounds and shared MC_MIRROR_S3_* parser.
func TestS_114_5_MirrorAlertAndS3Settings(t *testing.T) {
	a, err := LoadMirrorAlert(lookupMap(map[string]string{}))
	if err != nil {
		t.Fatalf("LoadMirrorAlert defaults: %v", err)
	}
	if a.Failures != 3 || a.Lag != 5*time.Minute {
		t.Errorf("defaults = %+v, want 3/5m", a)
	}
	a, err = LoadMirrorAlert(lookupMap(map[string]string{
		EnvMirrorAlertFailures: "1000",
		EnvMirrorAlertLag:      "24h",
	}))
	if err != nil || a.Failures != 1000 || a.Lag != 24*time.Hour {
		t.Errorf("max bounds = %+v, %v", a, err)
	}
	a, err = LoadMirrorAlert(lookupMap(map[string]string{
		EnvMirrorAlertFailures: "1",
		EnvMirrorAlertLag:      "1s",
	}))
	if err != nil || a.Failures != 1 || a.Lag != time.Second {
		t.Errorf("min bounds = %+v, %v", a, err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"failures zero", map[string]string{EnvMirrorAlertFailures: "0"}, EnvMirrorAlertFailures},
		{"failures over", map[string]string{EnvMirrorAlertFailures: "1001"}, EnvMirrorAlertFailures},
		{"failures invalid", map[string]string{EnvMirrorAlertFailures: "three"}, EnvMirrorAlertFailures},
		{"lag below", map[string]string{EnvMirrorAlertLag: "999ms"}, EnvMirrorAlertLag},
		{"lag above", map[string]string{EnvMirrorAlertLag: "24h1s"}, EnvMirrorAlertLag},
		{"lag invalid", map[string]string{EnvMirrorAlertLag: "soon"}, EnvMirrorAlertLag},
		{"whitespace", map[string]string{EnvMirrorAlertFailures: " 3"}, EnvMirrorAlertFailures},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadMirrorAlert(lookupMap(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("LoadMirrorAlert(%v) = %v, want error naming %s", tc.env, err, tc.want)
			}
		})
	}
	// LoadMirror enforces the same alert bounds.
	base := baseMirrorEnv()
	base[EnvMirrorAlertFailures] = "1001"
	if _, err := LoadMirror(lookupMap(base)); err == nil || !strings.Contains(err.Error(), EnvMirrorAlertFailures) {
		t.Errorf("LoadMirror accepted alert failures over bound: %v", err)
	}
	base = baseMirrorEnv()
	base[EnvMirrorAlertLag] = "25h"
	if _, err := LoadMirror(lookupMap(base)); err == nil || !strings.Contains(err.Error(), EnvMirrorAlertLag) {
		t.Errorf("LoadMirror accepted alert lag over bound: %v", err)
	}

	s3cfg, err := LoadMirrorS3(lookupMap(map[string]string{
		EnvMirrorS3Endpoint:  "https://s3.example.invalid",
		EnvMirrorS3Region:    "us-east-1",
		EnvMirrorS3Bucket:    "mirror-bucket",
		EnvMirrorS3Prefix:    "mirror/prod",
		EnvMirrorS3PathStyle: "true",
	}))
	if err != nil || s3cfg.Endpoint == "" || s3cfg.Region != "us-east-1" || s3cfg.Bucket != "mirror-bucket" ||
		s3cfg.Prefix != "mirror/prod" || !s3cfg.PathStyle {
		t.Errorf("LoadMirrorS3 = %+v, %v", s3cfg, err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing endpoint", map[string]string{EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b"}, EnvMirrorS3Endpoint},
		{"missing region", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Bucket: "b"}, EnvMirrorS3Region},
		{"missing bucket", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r"}, EnvMirrorS3Bucket},
		{"loose bool", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3PathStyle: "1"}, EnvMirrorS3PathStyle},
		{"padded bool", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3PathStyle: " true"}, EnvMirrorS3PathStyle},
		{"bad prefix", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "a//b"}, EnvMirrorS3Prefix},
		{"padded endpoint", map[string]string{EnvMirrorS3Endpoint: " https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b"}, EnvMirrorS3Endpoint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadMirrorS3(lookupMap(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("LoadMirrorS3(%v) = %v, want error naming %s", tc.env, err, tc.want)
			}
		})
	}
}
