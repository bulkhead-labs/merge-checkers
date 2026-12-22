package settings

// S-72-3: MC_MIRROR_* settings defaults, validation and bounds.
import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func baseMirrorEnv() map[string]string {
	return map[string]string{
		EnvMirrorS3Endpoint: "https://s3.example.invalid",
		EnvMirrorS3Region:   "us-east-1",
		EnvMirrorS3Bucket:   "mirror-bucket",
		EnvSecretsDir:       "/stack/secrets",
		EnvAgeIdentityFile:  "/stack/keys/mirror.agekey",
	}
}

func lookupMap(m map[string]string) func(string) string {
	return func(name string) string { return m[name] }
}

func TestS_72_3_MirrorSettingsDefaultsAndOverrides(t *testing.T) {
	m, err := LoadMirror(lookupMap(baseMirrorEnv()))
	if err != nil {
		t.Fatalf("LoadMirror defaults: %v", err)
	}
	if m.S3Endpoint != "https://s3.example.invalid" || m.S3Region != "us-east-1" || m.S3Bucket != "mirror-bucket" ||
		m.S3Prefix != "" || m.S3PathStyle ||
		m.PollInterval != 2*time.Second || m.SegmentMaxEvents != 10000 || m.SegmentMaxBytes != 64*1024*1024 ||
		m.SegmentMaxOpen != 5*time.Minute || m.RowGroupMaxRows != 2000 || m.RowGroupMaxBytes != 4*1024*1024 ||
		m.PartBytes != 8*1024*1024 || m.AlertFailures != 3 || m.AlertLag != 5*time.Minute ||
		m.SecretsDir != "/stack/secrets" || m.AgeIdentityFile != "/stack/keys/mirror.agekey" {
		t.Errorf("defaults = %+v", m)
	}

	env := baseMirrorEnv()
	env[EnvMirrorS3Prefix] = "mirror/prod"
	env[EnvMirrorS3PathStyle] = "true"
	env[EnvMirrorPollInterval] = "7s"
	env[EnvMirrorSegmentMaxEvents] = "42"
	env[EnvMirrorSegmentMaxBytes] = "12345"
	env[EnvMirrorSegmentMaxOpen] = "90s"
	env[EnvMirrorRowGroupMaxRows] = "17"
	env[EnvMirrorRowGroupMaxBytes] = "2222"
	env[EnvMirrorPartBytes] = "3333"
	env[EnvMirrorAlertFailures] = "9"
	env[EnvMirrorAlertLag] = "11m"
	m, err = LoadMirror(lookupMap(env))
	if err != nil {
		t.Fatalf("LoadMirror overrides: %v", err)
	}
	if m.S3Prefix != "mirror/prod" || !m.S3PathStyle || m.PollInterval != 7*time.Second ||
		m.SegmentMaxEvents != 42 || m.SegmentMaxBytes != 12345 || m.SegmentMaxOpen != 90*time.Second ||
		m.RowGroupMaxRows != 17 || m.RowGroupMaxBytes != 2222 || m.PartBytes != 3333 ||
		m.AlertFailures != 9 || m.AlertLag != 11*time.Minute {
		t.Errorf("overrides = %+v", m)
	}
}

func TestS_72_3_MirrorSettingsRejectInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing endpoint", map[string]string{EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Endpoint},
		{"missing region", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Region},
		{"missing bucket", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Bucket},
		{"whitespace endpoint", map[string]string{EnvMirrorS3Endpoint: " https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Endpoint},
		{"prefix leading slash", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "/mirror", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"prefix trailing slash", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "mirror/", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"prefix empty segment", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "mirror//prod", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"prefix control char", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "mirror/\x01prod", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"prefix invalid utf8", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "mirror/\xff", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"prefix traversal segment", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: "mirror/../prod", EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"prefix backslash", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvMirrorS3Prefix: `mirror\prod`, EnvSecretsDir: "s", EnvAgeIdentityFile: "i"}, EnvMirrorS3Prefix},
		{"bad bool", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorS3PathStyle: "yes-please"}, EnvMirrorS3PathStyle},
		{"poll too small", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorPollInterval: "999ms"}, EnvMirrorPollInterval},
		{"poll too large", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorPollInterval: "61s"}, EnvMirrorPollInterval},
		{"poll bad duration", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorPollInterval: "soon"}, EnvMirrorPollInterval},
		{"segment events zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorSegmentMaxEvents: "0"}, EnvMirrorSegmentMaxEvents},
		{"segment events negative", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorSegmentMaxEvents: "-2"}, EnvMirrorSegmentMaxEvents},
		{"segment bytes bad", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorSegmentMaxBytes: "lots"}, EnvMirrorSegmentMaxBytes},
		{"segment open zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorSegmentMaxOpen: "0s"}, EnvMirrorSegmentMaxOpen},
		{"row group rows zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorRowGroupMaxRows: "0"}, EnvMirrorRowGroupMaxRows},
		{"row group bytes zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorRowGroupMaxBytes: "0"}, EnvMirrorRowGroupMaxBytes},
		{"part bytes zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorPartBytes: "0"}, EnvMirrorPartBytes},
		{"part bytes too large", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorPartBytes: "100000000"}, EnvMirrorPartBytes},
		{"alert failures zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorAlertFailures: "0"}, EnvMirrorAlertFailures},
		{"alert lag zero", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s", EnvAgeIdentityFile: "i", EnvMirrorAlertLag: "0s"}, EnvMirrorAlertLag},
		{"secrets dir only", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvSecretsDir: "s"}, EnvSecretsDir},
		{"identity only", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b", EnvAgeIdentityFile: "i"}, EnvSecretsDir},
		{"no secrets paths", map[string]string{EnvMirrorS3Endpoint: "https://x", EnvMirrorS3Region: "r", EnvMirrorS3Bucket: "b"}, EnvSecretsDir},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadMirror(lookupMap(tc.env))
			if err == nil {
				t.Fatalf("LoadMirror accepted invalid config")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want mention of %s", err, tc.want)
			}
		})
	}
}

func TestS_72_3_MirrorSettingsHaveNoSecretValues(t *testing.T) {
	typ := reflect.TypeOf(Mirror{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		switch f.Type.Kind() {
		case reflect.String, reflect.Bool, reflect.Int, reflect.Int64:
		default:
			if f.Type != reflect.TypeOf(time.Second) {
				t.Errorf("unexpected Mirror field %s type %v", f.Name, f.Type)
			}
		}
		lowerName := strings.ToLower(f.Name)
		if lowerName == "secret" || strings.Contains(lowerName, "password") || strings.Contains(lowerName, "token") {
			t.Errorf("Mirror struct has secret-looking field %s", f.Name)
		}
	}
	m := baseMirrorEnv()
	m[EnvMirrorS3Endpoint] = "https://s3.example.invalid"
	got, err := LoadMirror(lookupMap(m))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Errorf("Validate on loaded settings: %v", err)
	}
	// Direct Validate enforces the same prefix rules as LoadMirror.
	got.S3Prefix = "mirror/"
	if err := got.Validate(); err == nil || !strings.Contains(err.Error(), EnvMirrorS3Prefix) {
		t.Errorf("Validate trailing-slash prefix = %v, want %s error", err, EnvMirrorS3Prefix)
	}
	got.S3Prefix = "mirror/prod"
	if err := got.Validate(); err != nil {
		t.Errorf("Validate valid prefix: %v", err)
	}
}
