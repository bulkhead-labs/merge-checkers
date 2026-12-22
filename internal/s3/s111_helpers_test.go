package s3

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

const (
	testPrefix       = "v1/orgs/acme"
	testBucket       = "mirror-bucket"
	testRegion       = "us-east-1"
	testAccessKey    = "TESTONLYMIRRORKEY"
	testSecretKey    = "TESTONLYMIRRORSECRETVALUE"
	testReadAccess   = "TESTONLYREADKEY"
	testReadSecret   = "TESTONLYREADSECRETVALUE"
	testAdminAccess  = "TESTONLYADMINKEY"
	testAdminSecret  = "TESTONLYADMINSECRETVALUE"
	testSessionToken = "TESTONLYSESSIONTOKENVALUE"
)

var testNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

type testEnvelope struct {
	fake   *s3fake.Server
	mirror *Client
	read   *Client
	admin  *Client
}

func newFakeServer(t *testing.T, cfg s3fake.Config) *s3fake.Server {
	t.Helper()
	if cfg.Region == "" {
		cfg.Region = testRegion
	}
	if cfg.Now.IsZero() {
		cfg.Now = testNow
	}
	if len(cfg.Buckets) == 0 {
		cfg.Buckets = []s3fake.Bucket{{
			Name: testBucket, Versioning: true, ObjectLock: true,
			DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
		}}
	}
	if len(cfg.Identities) == 0 {
		cfg.Identities = defaultIdentities()
	}
	srv, err := s3fake.NewServer(cfg)
	if err != nil {
		t.Fatalf("s3fake.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func defaultIdentities() []s3fake.Identity {
	return []s3fake.Identity{
		{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey, Role: s3fake.RoleMirror, Prefix: testPrefix},
		{AccessKeyID: testReadAccess, SecretAccessKey: testReadSecret, Role: s3fake.RoleMirrorRead, Prefix: testPrefix},
		{AccessKeyID: testAdminAccess, SecretAccessKey: testAdminSecret, Role: s3fake.RoleAdmin},
	}
}

func newTestClient(t *testing.T, endpoint, region, bucket, prefix string, pathStyle bool, accessKey, secretKey, sessionToken string, opts ...func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		Endpoint:  endpoint,
		Region:    region,
		Bucket:    bucket,
		Prefix:    prefix,
		PathStyle: pathStyle,
		Credentials: CredentialsFunc(func() (Credentials, error) {
			var token []byte
			if sessionToken != "" {
				token = []byte(sessionToken)
			}
			return NewCredentials(accessKey, []byte(secretKey), token), nil
		}),
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("s3.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newTestEnv(t *testing.T, bucketCfg ...s3fake.Bucket) *testEnvelope {
	t.Helper()
	if len(bucketCfg) == 0 {
		bucketCfg = []s3fake.Bucket{{
			Name: testBucket, Versioning: true, ObjectLock: true,
			DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
		}}
	}
	fake := newFakeServer(t, s3fake.Config{Buckets: bucketCfg})
	env := &testEnvelope{fake: fake}
	env.mirror = newTestClient(t, fake.URL(), testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "")
	env.read = newTestClient(t, fake.URL(), testRegion, testBucket, testPrefix, true, testReadAccess, testReadSecret, "")
	env.admin = newTestClient(t, fake.URL(), testRegion, testBucket, "", true, testAdminAccess, testAdminSecret, "")
	env.mirror.now = fake.Now
	env.read.now = fake.Now
	env.admin.now = fake.Now
	return env
}
