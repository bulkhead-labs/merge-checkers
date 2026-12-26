package ghfake_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

// TestS_66_1_AppJWTTimeWindow checks ghfake's App JWT time rules against
// GitHub's: exp is after now and at most 10 minutes ahead, iat is at most 60 s
// ahead, and an older iat is fine while exp holds.
func TestS_66_1_AppJWTTimeWindow(t *testing.T) {
	base := testNow
	clock := newTestClock(base)
	env := startEnvAt(t, clock)
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(app.PrivateKey),
	})
	defer clear(keyPEM)
	signer, err := appkey.FromPEM(keyPEM)
	if err != nil {
		t.Fatalf("appkey.FromPEM: %v", err)
	}
	appID := strconv.FormatInt(app.ID, 10)
	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	claims := func(iat, exp int64) map[string]any {
		return map[string]any{"iss": appID, "iat": iat, "exp": exp}
	}
	signAt := func(now time.Time) string {
		t.Helper()
		token, err := signer.SignAppJWT(context.Background(), appID, now)
		if err != nil {
			t.Fatalf("SignAppJWT: %v", err)
		}
		return token
	}
	check := func(t *testing.T, want int, token string) {
		t.Helper()
		res := doAPI(t, env, "GET", "/app", token, nil, nil)
		if res.Status != want {
			t.Fatalf("GET /app status = %d, want %d; body: %s", res.Status, want, res.Body)
		}
	}

	t.Run("signed_and_verified_across_second_boundary", func(t *testing.T) {
		clock.Set(base)
		token := signAt(base.Add(999 * time.Millisecond))
		clock.Set(base.Add(1001 * time.Millisecond))
		check(t, http.StatusOK, token)
	})

	t.Run("verified_eight_minutes_after_signing", func(t *testing.T) {
		clock.Set(base)
		token := signAt(base)
		clock.Set(base.Add(8 * time.Minute))
		check(t, http.StatusOK, token)
	})

	t.Run("github_documented_shape", func(t *testing.T) {
		clock.Set(base)
		token := ghfaketest.SignJWT(app, header, claims(base.Unix()-60, base.Unix()+600))
		check(t, http.StatusOK, token)
	})

	rejected := []struct {
		name   string
		claims map[string]any
	}{
		{"exp_over_10_min", claims(base.Unix()-60, base.Unix()+601)},
		{"iat_in_future", claims(base.Unix()+61, base.Unix()+300)},
		{"expired", claims(base.Unix()-60, base.Unix())},
		{"exp_equals_iat", claims(base.Unix()+30, base.Unix()+30)},
		{"exp_before_iat", claims(base.Unix()+30, base.Unix()+20)},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			clock.Set(base)
			token := ghfaketest.SignJWT(app, header, tc.claims)
			check(t, http.StatusUnauthorized, token)
		})
	}
}
