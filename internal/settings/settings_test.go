package settings

import (
	"reflect"
	"strings"
	"testing"
)

func TestS_24_4_SettingsLoadAndEnviron(t *testing.T) {
	env := map[string]string{
		EnvDatabaseURL:     "host=/tmp/sock user=postgres dbname=mc sslmode=disable",
		EnvListenAddr:      "127.0.0.1:20001",
		EnvGitHubAPIURL:    "http://127.0.0.1:20002/api/v3/",
		EnvGitHubWebURL:    "http://localhost:20002",
		EnvSignerURL:       "http://127.0.0.1:20003/",
		EnvSecretsDir:      "/stack/secrets",
		EnvAgeIdentityFile: "/stack/keys/signer.agekey",
		EnvGitHubAppID:     "12345",
		EnvMDS3Metadata:    "/stack/mds3/blob.jwt",
	}
	got := Load(func(name string) string { return env[name] })
	if got.DatabaseURL != env[EnvDatabaseURL] ||
		got.ListenAddr != env[EnvListenAddr] ||
		got.GitHubAPIURL != env[EnvGitHubAPIURL] ||
		got.GitHubWebURL != env[EnvGitHubWebURL] ||
		got.SignerURL != env[EnvSignerURL] ||
		got.SecretsDir != env[EnvSecretsDir] ||
		got.AgeIdentityFile != env[EnvAgeIdentityFile] ||
		got.GitHubAppID != env[EnvGitHubAppID] ||
		got.MDS3Metadata != env[EnvMDS3Metadata] {
		t.Fatalf("Load returned %+v", got)
	}

	environ := got.Environ()
	if len(environ) != len(env) {
		t.Fatalf("Environ = %v, want %d entries", environ, len(env))
	}
	seen := map[string]string{}
	for _, entry := range environ {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("bad env entry %q", entry)
		}
		seen[name] = value
	}
	if !reflect.DeepEqual(seen, env) {
		t.Errorf("Environ values = %v, want %v", seen, env)
	}

	partial := Settings{DatabaseURL: "dsn", ListenAddr: "127.0.0.1:1234"}
	if got := partial.Environ(); len(got) != 2 || got[0] != EnvDatabaseURL+"=dsn" || got[1] != EnvListenAddr+"=127.0.0.1:1234" {
		t.Errorf("partial Environ = %v", got)
	}
	if got := (Settings{}).Environ(); len(got) != 0 {
		t.Errorf("empty Environ = %v", got)
	}
}

func TestS_24_4_SettingsHaveNoSecretFields(t *testing.T) {
	typ := reflect.TypeOf(Settings{})
	want := map[string]bool{
		"DatabaseURL":     true,
		"ListenAddr":      true,
		"GitHubAPIURL":    true,
		"GitHubWebURL":    true,
		"SignerURL":       true,
		"SecretsDir":      true,
		"AgeIdentityFile": true,
		"GitHubAppID":     true,
		"MDS3Metadata":    true,
	}
	if typ.NumField() != len(want) {
		t.Fatalf("Settings has %d fields, want %d", typ.NumField(), len(want))
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !want[f.Name] {
			t.Errorf("unexpected Settings field %q", f.Name)
		}
		if f.Type.Kind() != reflect.String {
			t.Errorf("Settings field %s is %v, want a non-secret string path/URL", f.Name, f.Type)
		}
	}
}
