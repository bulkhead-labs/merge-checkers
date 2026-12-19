package appkey_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

func TestS_20_4_SignsGitHubAppJWT(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	signer, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("FromPEM: %v", err)
	}
	now := time.Date(2026, 12, 19, 12, 34, 56, 0, time.UTC)
	token, err := signer.SignAppJWT(context.Background(), "123456", now)
	if err != nil {
		t.Fatalf("SignAppJWT: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts, want 3", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatal(err)
	}
	if header["alg"] != "RS256" || header["typ"] != "JWT" {
		t.Errorf("header = %v, want alg RS256 typ JWT", header)
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != "123456" {
		t.Errorf("iss = %v, want 123456", claims["iss"])
	}
	if int64(claims["iat"].(float64)) != now.Add(-60*time.Second).Unix() {
		t.Errorf("iat = %v, want %d", claims["iat"], now.Add(-60*time.Second).Unix())
	}
	if int64(claims["exp"].(float64)) != now.Add(9*time.Minute).Unix() {
		t.Errorf("exp = %v, want %d", claims["exp"], now.Add(9*time.Minute).Unix())
	}
	if len(claims) != 3 {
		t.Errorf("claims = %v, want exactly iss, iat, exp", claims)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("RS256 signature does not verify: %v", err)
	}

	// PKCS#8 RSA keys are accepted too.
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appkey.FromPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})); err != nil {
		t.Errorf("FromPEM PKCS#8: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := signer.SignAppJWT(ctx, "123456", now); err == nil {
		t.Error("SignAppJWT with canceled context succeeded, want error")
	}
	if _, err := signer.SignAppJWT(context.Background(), "", now); err == nil {
		t.Error("SignAppJWT with empty app id succeeded, want error")
	}
}

func TestS_20_4_RejectsBadKeys(t *testing.T) {
	goodKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	goodPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(goodKey)})
	smallKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(smallKey)})
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSEC1, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecSEC1})
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPKCS8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8})
	encryptedPEM := pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte("not-a-key"),
	})
	encryptedPKCS8 := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("not-a-key")})
	malformed := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("not-a-key")})

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"not_pem", []byte("not a key")},
		{"rsa_1024", smallPEM},
		{"ec_sec1", ecPEM},
		{"ec_pkcs8", ecPKCS8PEM},
		{"encrypted_pem_headers", encryptedPEM},
		{"encrypted_pkcs8", encryptedPKCS8},
		{"malformed_pkcs1", malformed},
		{"two_blocks", append(append([]byte(nil), goodPEM...), goodPEM...)},
		{"trailing_data", append(append([]byte(nil), goodPEM...), []byte("trailing\n")...)},
		{"public_key", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not-a-private-key")})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := appkey.FromPEM(tc.data)
			if err == nil || signer != nil {
				t.Errorf("FromPEM succeeded: signer=%v err=%v", signer, err)
			}
			if err != nil && strings.Contains(err.Error(), "MII") {
				t.Errorf("error looks like it contains key material: %v", err)
			}
		})
	}
}

func TestS_20_4_NoKeyAccessor(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	signer, err := appkey.FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("FromPEM: %v", err)
	}
	var _ appkey.JWTSigner = signer

	typ := reflect.TypeOf(signer)
	if typ.Kind() != reflect.Pointer {
		t.Fatalf("concrete signer type = %v, want pointer", typ)
	}
	elem := typ.Elem()
	for i := 0; i < elem.NumField(); i++ {
		field := elem.Field(i)
		if field.IsExported() {
			t.Errorf("signer has exported field %q", field.Name)
		}
	}
	bytesType := reflect.TypeOf([]byte(nil))
	rsaPtrType := reflect.TypeOf((*rsa.PrivateKey)(nil))
	rsaType := reflect.TypeOf(rsa.PrivateKey{})
	for i := 0; i < typ.NumMethod(); i++ {
		method := typ.Method(i)
		if strings.Contains(strings.ToLower(method.Name), "key") {
			t.Errorf("signer has method %q that may expose the key", method.Name)
		}
		for j := 0; j < method.Type.NumOut(); j++ {
			out := method.Type.Out(j)
			if out == bytesType || out == rsaPtrType || out == rsaType {
				t.Errorf("method %s returns %v", method.Name, out)
			}
		}
		for j := 0; j < method.Type.NumIn(); j++ {
			in := method.Type.In(j)
			if in == rsaPtrType || in == rsaType {
				t.Errorf("method %s accepts %v", method.Name, in)
			}
		}
	}
	for _, formatted := range []string{
		fmt.Sprintf("%v", signer),
		fmt.Sprintf("%+v", signer),
		fmt.Sprintf("%#v", signer),
		fmt.Sprintf("%s", signer),
	} {
		if !strings.Contains(formatted, "redacted") {
			t.Errorf("formatted signer = %q, want redacted", formatted)
		}
	}
}
