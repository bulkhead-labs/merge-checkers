package s3fake_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

func requireClientStatus(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d %s", status, code)
	}
	var se *s3.Error
	if !errors.As(err, &se) {
		t.Fatalf("error type %T: %v", err, err)
	}
	if se.Status != status || se.Code != code {
		t.Fatalf("error = %+v, want status=%d code=%s", se, status, code)
	}
}

// S-111-6: fake WORM/versioning, role permissions, prefix scope and prerequisites.
func TestS_111_6_FakeWORMPermissionsAndPrerequisites(t *testing.T) {
	t.Run("mirror and mirror-read roles and prefix scope", func(t *testing.T) {
		srv := startFake(t, s3fake.Config{})
		ctx := context.Background()
		mirror := fakeClient(t, srv, fakeAccess, fakeSecret, "", fakeBucket, fakePrefix)
		mirrorWide := fakeClient(t, srv, fakeAccess, fakeSecret, "", fakeBucket, "")
		read := fakeClient(t, srv, fakeReadAccess, fakeReadSecret, "", fakeBucket, fakePrefix)
		readWide := fakeClient(t, srv, fakeReadAccess, fakeReadSecret, "", fakeBucket, "")
		admin := fakeClient(t, srv, fakeAdminAccess, fakeAdminSecret, "", fakeBucket, "")

		// Mirror allowed operations inside the prefix, compliance retention applied.
		key := fakePrefix + "/obj.txt"
		res, err := mirror.PutObject(ctx, key, s3.BytesPayload([]byte("v1")), s3.PutOptions{IfNoneMatch: "*"})
		if err != nil {
			t.Fatalf("mirror PutObject: %v", err)
		}
		if res.VersionID == "" {
			t.Fatal("versioning enabled bucket returned empty version id")
		}
		versions := srv.Versions(key)
		if len(versions) != 1 {
			t.Fatalf("versions = %d, want 1", len(versions))
		}
		if versions[0].RetentionMode != "COMPLIANCE" || !versions[0].RetainUntil.Equal(fakeNow.Add(365*24*time.Hour)) {
			t.Fatalf("default compliance retention = %+v", versions[0])
		}
		if _, err := mirror.PutObject(ctx, key, s3.BytesPayload([]byte("overwrite")), s3.PutOptions{IfNoneMatch: "*"}); err == nil {
			t.Fatal("conditional overwrite succeeded")
		} else {
			requireClientStatus(t, err, 412, "PreconditionFailed")
		}
		if got, _ := srv.Latest(key); string(got.Data) != "v1" {
			t.Fatalf("conditional overwrite changed bytes: %q", got.Data)
		}
		// A new version does not erase an older locked version.
		res2, err := mirror.PutObject(ctx, key, s3.BytesPayload([]byte("v2")), s3.PutOptions{})
		if err != nil {
			t.Fatalf("second PutObject: %v", err)
		}
		if res2.VersionID == res.VersionID {
			t.Fatal("second version reused version id")
		}
		versions = srv.Versions(key)
		if len(versions) != 2 || string(versions[0].Data) != "v1" || string(versions[1].Data) != "v2" {
			t.Fatalf("versions after overwrite = %+v", versions)
		}
		obj, err := mirror.GetObject(ctx, key, 1024)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(obj.Body)
		_ = obj.Body.Close()
		if string(got) != "v2" {
			t.Fatalf("latest bytes = %q", got)
		}
		if _, err := mirror.HeadObject(ctx, key); err != nil {
			t.Fatalf("mirror HeadObject: %v", err)
		}
		listed, err := mirror.ListObjectsV2(ctx, s3.ListObjectsV2Input{Prefix: fakePrefix + "/"})
		if err != nil || len(listed.Contents) != 1 || listed.Contents[0].Key != key {
			t.Fatalf("mirror ListObjectsV2 = %+v, %v", listed, err)
		}

		// Allowed multipart operations, but ListMultipartUploads is not granted.
		multiKey := fakePrefix + "/multi.bin"
		uploadID, err := mirror.CreateMultipartUpload(ctx, multiKey, s3.PutOptions{})
		if err != nil {
			t.Fatalf("mirror CreateMultipartUpload: %v", err)
		}
		part, err := mirror.UploadPart(ctx, multiKey, uploadID, 1, s3.BytesPayload([]byte("part")))
		if err != nil {
			t.Fatalf("mirror UploadPart: %v", err)
		}
		if _, err := mirror.ListParts(ctx, multiKey, uploadID, s3.ListPartsInput{}); err != nil {
			t.Fatalf("mirror ListParts: %v", err)
		}
		if _, err := mirror.CompleteMultipartUpload(ctx, multiKey, uploadID, []s3.CompletedPart{part}); err != nil {
			t.Fatalf("mirror CompleteMultipartUpload: %v", err)
		}
		if _, err := mirror.ListMultipartUploads(ctx, fakePrefix+"/"); err == nil {
			t.Fatal("mirror ListMultipartUploads succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}

		// Seed outside-prefix objects with admin so denied reads have real targets.
		if _, err := admin.PutObject(ctx, "v1/orgs/other/outside.txt", s3.BytesPayload([]byte("outside")), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.PutObject(ctx, "v1/orgs/acme2/sibling.txt", s3.BytesPayload([]byte("sibling")), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}

		beforeVersions := len(srv.Versions(key))
		beforeOutside := len(srv.Versions("v1/orgs/other/outside.txt"))
		beforeUploads := len(srv.Uploads())

		// Mirror denied: outside prefix/sibling boundary, bucket config, forbidden raw ops.
		if _, err := mirrorWide.GetObject(ctx, "v1/orgs/other/outside.txt", 1024); err == nil {
			t.Fatal("mirror read outside prefix succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := mirrorWide.PutObject(ctx, "v1/orgs/acme2/sibling.txt", s3.BytesPayload([]byte("x")), s3.PutOptions{}); err == nil {
			t.Fatal("mirror write outside prefix succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := mirrorWide.ListObjectsV2(ctx, s3.ListObjectsV2Input{Prefix: "v1/orgs/other/"}); err == nil {
			t.Fatal("mirror list outside prefix succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := mirrorWide.ListObjectsV2(ctx, s3.ListObjectsV2Input{Prefix: "v1/orgs/acme2"}); err == nil {
			t.Fatal("mirror sibling prefix list succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := mirrorWide.ListObjectsV2(ctx, s3.ListObjectsV2Input{}); err == nil {
			t.Fatal("mirror bucket-root list succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := mirror.GetBucketVersioning(ctx); err == nil {
			t.Fatal("mirror GetBucketVersioning succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := mirror.GetBucketObjectLockConfiguration(ctx); err == nil {
			t.Fatal("mirror GetBucketObjectLockConfiguration succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		mirrorSpec := rawSign{AccessKey: fakeAccess, SecretKey: fakeSecret, Region: fakeRegion, Now: fakeNow}
		adminSpec := specAdmin()

		// Raw signed list requests enforce the configured prefix boundary:
		// exact configured prefix (no trailing slash) is denied, and a scoped
		// trailing-slash list never returns the sibling prefix object.
		for _, spec := range []rawSign{
			mirrorSpec,
			{AccessKey: fakeReadAccess, SecretKey: fakeReadSecret, Region: fakeRegion, Now: fakeNow},
		} {
			resp, body := rawRequest(t, srv, http.MethodGet,
				"/"+fakeBucket+"?list-type=2&prefix="+manualEncode(fakePrefix, false), nil, nil, spec)
			if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
				t.Fatalf("raw exact configured prefix list = %d %s", resp.StatusCode, body)
			}
			resp, body = rawRequest(t, srv, http.MethodGet,
				"/"+fakeBucket+"?list-type=2&prefix="+manualEncode(fakePrefix+"/", false), nil, nil, spec)
			if resp.StatusCode != 200 || strings.Contains(string(body), "sibling") || strings.Contains(string(body), "acme2") {
				t.Fatalf("raw scoped list = %d %s", resp.StatusCode, body)
			}
		}
		resp, body := rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key, nil, nil, mirrorSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("mirror DeleteObject = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key+"?retention=", []byte(retentionBody("GOVERNANCE", fakeNow.Add(time.Hour))),
			map[string]string{"Content-Type": "application/xml"}, mirrorSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("mirror PutObjectRetention = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key+"?legal-hold=", []byte(`<LegalHold><Status>ON</Status></LegalHold>`),
			map[string]string{"Content-Type": "application/xml"}, mirrorSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("mirror PutObjectLegalHold = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodGet, "/"+fakeBucket+"?uploads=&prefix="+manualEncode(fakePrefix+"/", false), nil, nil, mirrorSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("mirror raw ListMultipartUploads = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodGet, "/"+fakeBucket+"?versioning=", nil, nil, mirrorSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("mirror raw GetBucketVersioning = %d %s", resp.StatusCode, body)
		}

		// mirror-read allowed reads and bucket prerequisites only.
		if _, err := read.GetObject(ctx, key, 1024); err != nil {
			t.Fatalf("mirror-read GetObject: %v", err)
		}
		if _, err := read.HeadObject(ctx, key); err != nil {
			t.Fatalf("mirror-read HeadObject: %v", err)
		}
		if _, err := read.ListObjectsV2(ctx, s3.ListObjectsV2Input{Prefix: fakePrefix + "/"}); err != nil {
			t.Fatalf("mirror-read ListObjectsV2: %v", err)
		}
		if ver, err := read.GetBucketVersioning(ctx); err != nil || ver != s3.VersioningEnabled {
			t.Fatalf("mirror-read GetBucketVersioning = %q, %v", ver, err)
		}
		if lock, err := read.GetBucketObjectLockConfiguration(ctx); err != nil || lock.ObjectLockEnabled != "Enabled" ||
			lock.DefaultRetention == nil || lock.DefaultRetention.Mode != "COMPLIANCE" || lock.DefaultRetention.Days != 365 {
			t.Fatalf("mirror-read GetBucketObjectLockConfiguration = %+v, %v", lock, err)
		}
		if _, err := readWide.GetObject(ctx, "v1/orgs/other/outside.txt", 1024); err == nil {
			t.Fatal("mirror-read outside prefix succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := readWide.ListObjectsV2(ctx, s3.ListObjectsV2Input{Prefix: "v1/orgs/other/"}); err == nil {
			t.Fatal("mirror-read outside list succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := read.PutObject(ctx, fakePrefix+"/read-write.txt", s3.BytesPayload([]byte("no")), s3.PutOptions{}); err == nil {
			t.Fatal("mirror-read PutObject succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := read.CreateMultipartUpload(ctx, fakePrefix+"/read-multi.txt", s3.PutOptions{}); err == nil {
			t.Fatal("mirror-read CreateMultipartUpload succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		// An upload created by mirror is not usable by mirror-read.
		uploadKey := fakePrefix + "/read-upload.bin"
		uploadID2, err := mirror.CreateMultipartUpload(ctx, uploadKey, s3.PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := read.UploadPart(ctx, uploadKey, uploadID2, 1, s3.BytesPayload([]byte("no"))); err == nil {
			t.Fatal("mirror-read UploadPart succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := read.ListParts(ctx, uploadKey, uploadID2, s3.ListPartsInput{}); err == nil {
			t.Fatal("mirror-read ListParts succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if err := read.AbortMultipartUpload(ctx, uploadKey, uploadID2); err == nil {
			t.Fatal("mirror-read AbortMultipartUpload succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		if _, err := read.ListMultipartUploads(ctx, fakePrefix+"/"); err == nil {
			t.Fatal("mirror-read ListMultipartUploads succeeded")
		} else {
			requireClientStatus(t, err, 403, "AccessDenied")
		}
		// Raw mirror-read forbidden operations.
		readSpec := rawSign{AccessKey: fakeReadAccess, SecretKey: fakeReadSecret, Region: fakeRegion, Now: fakeNow}
		resp, body = rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key, nil, nil, readSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("read DeleteObject = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key+"?retention=", []byte(retentionBody("GOVERNANCE", fakeNow.Add(time.Hour))),
			map[string]string{"Content-Type": "application/xml"}, readSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("read PutObjectRetention = %d %s", resp.StatusCode, body)
		}

		// No denied request changed state.
		if len(srv.Versions(key)) != beforeVersions ||
			len(srv.Versions("v1/orgs/other/outside.txt")) != beforeOutside ||
			len(srv.Uploads()) != beforeUploads+1 {
			t.Fatalf("denied requests changed state: versions=%d uploads=%d", len(srv.Versions(key)), len(srv.Uploads()))
		}
		if err := mirror.AbortMultipartUpload(ctx, uploadKey, uploadID2); err != nil {
			t.Fatal(err)
		}

		// Admin raw Delete/PutRetention are denied by Compliance WORM and never
		// change bytes or retention.
		resp, body = rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key, nil, nil, adminSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("admin DeleteObject retained = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key+"?versionId="+res.VersionID, nil, nil, adminSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("admin DeleteObjectVersion retained = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key+"?retention=",
			[]byte(retentionBody("COMPLIANCE", fakeNow.Add(time.Hour))), map[string]string{"Content-Type": "application/xml"}, adminSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("admin shorten compliance retention = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key+"?retention=",
			[]byte(retentionBody("GOVERNANCE", fakeNow.Add(500*24*time.Hour))), map[string]string{"Content-Type": "application/xml"}, adminSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("admin change compliance to governance = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key, nil,
			map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}, adminSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("admin bypass compliance = %d %s", resp.StatusCode, body)
		}
		after := srv.Versions(key)
		if len(after) != beforeVersions || after[0].RetentionMode != "COMPLIANCE" || !after[0].RetainUntil.Equal(fakeNow.Add(365*24*time.Hour)) {
			t.Fatalf("WORM denial changed state: %+v", after)
		}

		// Admin legal hold works and blocks deletion even without retention.
		plainKey := "v1/orgs/acme/legal-hold.txt"
		plainBucket := "plain-bucket"
		plainSrv := startFake(t, s3fake.Config{
			Buckets: []s3fake.Bucket{{
				Name: plainBucket, Versioning: true, ObjectLock: true,
			}},
		})
		plainAdmin := fakeClient(t, plainSrv, fakeAdminAccess, fakeAdminSecret, "", plainBucket, "")
		if _, err := plainAdmin.PutObject(ctx, plainKey, s3.BytesPayload([]byte("held")), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		resp, body = rawRequest(t, plainSrv, http.MethodPut, "/"+plainBucket+"/"+plainKey+"?legal-hold=",
			[]byte(`<LegalHold><Status>ON</Status></LegalHold>`), map[string]string{"Content-Type": "application/xml"}, adminSpec)
		if resp.StatusCode != 200 {
			t.Fatalf("admin legal hold ON = %d %s", resp.StatusCode, body)
		}
		if v, _ := plainSrv.Latest(plainKey); !v.LegalHold {
			t.Fatal("legal hold not stored")
		}
		resp, body = rawRequest(t, plainSrv, http.MethodDelete, "/"+plainBucket+"/"+plainKey, nil, nil, adminSpec)
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("delete under legal hold = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, plainSrv, http.MethodPut, "/"+plainBucket+"/"+plainKey+"?legal-hold=",
			[]byte(`<LegalHold><Status>OFF</Status></LegalHold>`), map[string]string{"Content-Type": "application/xml"}, adminSpec)
		if resp.StatusCode != 200 {
			t.Fatalf("admin legal hold OFF = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, plainSrv, http.MethodDelete, "/"+plainBucket+"/"+plainKey, nil, nil, adminSpec)
		if resp.StatusCode != 204 {
			t.Fatalf("delete after legal hold OFF = %d %s", resp.StatusCode, body)
		}
		if _, ok := plainSrv.Latest(plainKey); ok {
			t.Fatal("object remained after legal hold cleared delete")
		}
	})

	t.Run("compliance expiry via injected clock", func(t *testing.T) {
		srv := startFake(t, s3fake.Config{})
		admin := fakeClient(t, srv, fakeAdminAccess, fakeAdminSecret, "", fakeBucket, "")
		ctx := context.Background()
		key := "v1/orgs/acme/expire.txt"
		if _, err := admin.PutObject(ctx, key, s3.BytesPayload([]byte("locked")), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		resp, _ := rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key, nil, nil, specAdmin())
		if resp.StatusCode != 403 {
			t.Fatalf("delete before expiry = %d", resp.StatusCode)
		}
		srv.Advance(365*24*time.Hour + time.Second)
		resp, body := rawRequest(t, srv, http.MethodDelete, "/"+fakeBucket+"/"+key, nil, nil, rawSign{
			AccessKey: fakeAdminAccess, SecretKey: fakeAdminSecret, Region: fakeRegion, Now: srv.Now(),
		})
		if resp.StatusCode != 204 {
			t.Fatalf("delete after expiry = %d %s", resp.StatusCode, body)
		}
		if _, ok := srv.Latest(key); ok {
			t.Fatal("expired retained object was not deleted")
		}
	})

	t.Run("governance bypass and prerequisites representations", func(t *testing.T) {
		srv := startFake(t, s3fake.Config{
			Buckets: []s3fake.Bucket{
				{Name: "gov-bucket", Versioning: true, ObjectLock: true, DefaultRetention: &s3fake.Retention{Mode: "GOVERNANCE", Days: 30}},
				{Name: "disabled-bucket"},
				{Name: "missing-default", Versioning: true, ObjectLock: true},
			},
		})
		ctx := context.Background()
		admin := fakeClient(t, srv, fakeAdminAccess, fakeAdminSecret, "", "gov-bucket", "")
		key := "v1/orgs/acme/gov.txt"
		if _, err := admin.PutObject(ctx, key, s3.BytesPayload([]byte("gov")), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		v, _ := srv.Latest(key)
		if v.RetentionMode != "GOVERNANCE" || !v.RetainUntil.Equal(fakeNow.Add(30*24*time.Hour)) {
			t.Fatalf("governance retention = %+v", v)
		}
		resp, body := rawRequest(t, srv, http.MethodDelete, "/gov-bucket/"+key, nil, nil, specAdmin())
		if resp.StatusCode != 403 || !strings.Contains(string(body), "AccessDenied") {
			t.Fatalf("governance delete without bypass = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodDelete, "/gov-bucket/"+key, nil,
			map[string]string{"X-Amz-Bypass-Governance-Retention": "true"}, specAdmin())
		if resp.StatusCode != 204 {
			t.Fatalf("governance delete with bypass = %d %s", resp.StatusCode, body)
		}

		readPrefix := func(bucket string) *s3.Client {
			return fakeClient(t, srv, fakeReadAccess, fakeReadSecret, "", bucket, "")
		}
		ver, err := readPrefix("disabled-bucket").GetBucketVersioning(ctx)
		if err != nil || ver != s3.VersioningUnset {
			t.Fatalf("disabled versioning = %q, %v", ver, err)
		}
		lock, err := readPrefix("disabled-bucket").GetBucketObjectLockConfiguration(ctx)
		if err != nil || lock.ObjectLockEnabled != "" || lock.DefaultRetention != nil {
			t.Fatalf("disabled object lock = %+v, %v", lock, err)
		}
		ver, err = readPrefix("missing-default").GetBucketVersioning(ctx)
		if err != nil || ver != s3.VersioningEnabled {
			t.Fatalf("missing-default versioning = %q, %v", ver, err)
		}
		lock, err = readPrefix("missing-default").GetBucketObjectLockConfiguration(ctx)
		if err != nil || lock.ObjectLockEnabled != "Enabled" || lock.DefaultRetention != nil {
			t.Fatalf("missing-default object lock = %+v, %v", lock, err)
		}
		lock, err = readPrefix("gov-bucket").GetBucketObjectLockConfiguration(ctx)
		if err != nil || lock.ObjectLockEnabled != "Enabled" || lock.DefaultRetention == nil ||
			lock.DefaultRetention.Mode != "GOVERNANCE" || lock.DefaultRetention.Days != 30 {
			t.Fatalf("governance object lock = %+v, %v", lock, err)
		}
		// Invalid ListObjectsV2 continuation tokens are rejected with 400.
		resp, body = rawRequest(t, srv, http.MethodGet,
			"/gov-bucket?list-type=2&prefix="+manualEncode("v1/orgs/acme/", false)+"&continuation-token="+manualEncode("not-base64!", false),
			nil, nil, specAdmin())
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "InvalidArgument") {
			t.Fatalf("invalid continuation token = %d %s", resp.StatusCode, body)
		}
	})
}

func retentionBody(mode string, until time.Time) string {
	return `<Retention><Mode>` + mode + `</Mode><RetainUntilDate>` + until.UTC().Format(time.RFC3339) + `</RetainUntilDate></Retention>`
}

func readAllClose(rc interface {
	Read([]byte) (int, error)
	Close() error
}) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := rc.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			_ = rc.Close()
			if err.Error() == "EOF" {
				return out, nil
			}
			return out, err
		}
	}
}
