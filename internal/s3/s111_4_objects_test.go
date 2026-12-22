package s3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

// S-111-4: client object operations against the fake, both URL styles.
func TestS_111_4_ObjectsListAndBucketReads(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := testPrefix + "/manifest.json"
	body := []byte(`{"manifest":true}`)
	meta := map[string]string{"mc-segment-id": "abc123"}

	res, err := env.mirror.PutObject(ctx, key, BytesPayload(body), PutOptions{
		IfNoneMatch: "*",
		ContentType: "application/json",
		Metadata:    meta,
	})
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if res.ETag == "" || res.VersionID == "" {
		t.Fatalf("PutObject result = %+v", res)
	}
	info, err := env.mirror.HeadObject(ctx, key)
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if info.Size != int64(len(body)) || info.ETag != res.ETag || info.VersionID != res.VersionID || !reflect.DeepEqual(info.Metadata, meta) {
		t.Fatalf("HeadObject = %+v", info)
	}
	obj, err := env.mirror.GetObject(ctx, key, 1024)
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	gotBytes, err := io.ReadAll(obj.Body)
	if err != nil {
		t.Fatalf("read GetObject: %v", err)
	}
	_ = obj.Body.Close()
	if !bytes.Equal(gotBytes, body) || obj.ETag != res.ETag || obj.VersionID != res.VersionID || !reflect.DeepEqual(obj.Metadata, meta) {
		t.Fatalf("GetObject = %+v body=%q", obj, gotBytes)
	}
	if obj.LastModified.IsZero() {
		t.Fatal("LastModified is zero")
	}

	// Conditional write-once refusal leaves the bytes unchanged.
	if _, err := env.mirror.PutObject(ctx, key, BytesPayload([]byte("overwrite")), PutOptions{IfNoneMatch: "*"}); err == nil {
		t.Fatal("conditional PutObject overwrote existing object")
	} else {
		var se *Error
		if !errors.As(err, &se) {
			t.Fatalf("error type %T", err)
		}
		if se.Status != http.StatusPreconditionFailed || se.Code != "PreconditionFailed" || !se.IsConditional() || se.IsRetryable() {
			t.Fatalf("conditional error = %+v", se)
		}
	}
	obj2, err := env.mirror.GetObject(ctx, key, 1024)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := io.ReadAll(obj2.Body)
	_ = obj2.Body.Close()
	if !bytes.Equal(after, body) {
		t.Fatalf("bytes changed after 412: %q", after)
	}

	// Injectable 409 ConditionalRequestConflict leaves bytes unchanged.
	env.fake.Inject("PutObject", s3fake.Failure{Status: http.StatusConflict, Code: "ConditionalRequestConflict"})
	if _, err := env.mirror.PutObject(ctx, key, BytesPayload([]byte("race")), PutOptions{IfNoneMatch: "*"}); err == nil {
		t.Fatal("injected 409 was not returned")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != http.StatusConflict || se.Code != "ConditionalRequestConflict" || !se.IsConditional() || se.IsRetryable() {
			t.Fatalf("409 error = %#v", err)
		}
	}
	obj3, err := env.mirror.GetObject(ctx, key, 1024)
	if err != nil {
		t.Fatal(err)
	}
	after, _ = io.ReadAll(obj3.Body)
	_ = obj3.Body.Close()
	if !bytes.Equal(after, body) {
		t.Fatalf("bytes changed after 409: %q", after)
	}

	// Bounds fail before returning an over-limit body when Content-Length is
	// known, and the streaming wrapper enforces maxBytes without trusting
	// Content-Length.
	if _, err := env.mirror.GetObject(ctx, key, 4); err == nil {
		t.Fatal("over-limit GetObject succeeded")
	} else {
		var tooLarge *Error
		if !errors.As(err, &tooLarge) || tooLarge.Kind != KindTooLarge || tooLarge.IsRetryable() {
			t.Fatalf("over-limit GetObject error = %#v", err)
		}
	}
	bctx, bcancel := context.WithCancel(context.Background())
	streamBody := newObjectBody("GetObject", io.NopCloser(strings.NewReader("1234567890")), bctx, bcancel, 4)
	_, err = io.ReadAll(streamBody)
	_ = streamBody.Close()
	var tooLarge *Error
	if !errors.As(err, &tooLarge) || tooLarge.Kind != KindTooLarge || tooLarge.IsRetryable() {
		t.Fatalf("streaming over-limit error = %#v", err)
	}

	// Missing object errors.
	if _, err := env.mirror.GetObject(ctx, key+"-missing", 1024); err == nil {
		t.Fatal("missing GetObject succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 404 || se.Code != "NoSuchKey" || !se.IsNotFound() || se.IsRetryable() {
			t.Fatalf("missing GetObject error = %+v", se)
		}
	}
	if _, err := env.mirror.HeadObject(ctx, key+"-missing"); err == nil {
		t.Fatal("missing HeadObject succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 404 || se.Code != "NoSuchKey" || !se.IsNotFound() {
			t.Fatalf("missing HeadObject error = %+v", se)
		}
	}

	// ListObjectsV2 prefix/delimiter/pagination/start-after.
	for _, name := range []string{"a/1.txt", "a/2.txt", "b/1.txt", "c.txt"} {
		if _, err := env.mirror.PutObject(ctx, testPrefix+"/list/"+name, BytesPayload([]byte(name)), PutOptions{}); err != nil {
			t.Fatalf("put %s: %v", name, err)
		}
	}
	page, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{
		Prefix: testPrefix + "/list/", Delimiter: "/", MaxKeys: 2,
	})
	if err != nil {
		t.Fatalf("ListObjectsV2 page 1: %v", err)
	}
	if !page.IsTruncated || page.NextContinuationToken == "" || len(page.Contents) != 0 ||
		!reflect.DeepEqual(page.CommonPrefixes, []string{testPrefix + "/list/a/", testPrefix + "/list/b/"}) {
		t.Fatalf("page 1 = %+v", page)
	}
	page2, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{
		Prefix: testPrefix + "/list/", Delimiter: "/", MaxKeys: 2, ContinuationToken: page.NextContinuationToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page2.IsTruncated || len(page2.Contents) != 1 || page2.Contents[0].Key != testPrefix+"/list/c.txt" {
		t.Fatalf("page 2 = %+v", page2)
	}
	// Flat listing pagination with max-keys and start-after.
	flat1, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{
		Prefix: testPrefix + "/list/", MaxKeys: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !flat1.IsTruncated || len(flat1.Contents) != 2 {
		t.Fatalf("flat page 1 = %+v", flat1)
	}
	flat2, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{
		Prefix: testPrefix + "/list/", MaxKeys: 2, ContinuationToken: flat1.NextContinuationToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if flat2.IsTruncated || len(flat2.Contents) != 2 || flat2.Contents[1].Key != testPrefix+"/list/c.txt" {
		t.Fatalf("flat page 2 = %+v", flat2)
	}
	startAfter, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{
		Prefix: testPrefix + "/list/", StartAfter: testPrefix + "/list/a/2.txt", MaxKeys: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(startAfter.Contents) != 2 || startAfter.Contents[0].Key != testPrefix+"/list/b/1.txt" {
		t.Fatalf("start-after = %+v", startAfter)
	}

	// Sibling prefix isolation: exact configured prefix needs a trailing
	// slash, and scoped listings never include sibling keys.
	siblingKey := testPrefix + "2/sibling.txt"
	if _, err := env.admin.PutObject(ctx, siblingKey, BytesPayload([]byte("sibling")), PutOptions{}); err != nil {
		t.Fatalf("seed sibling: %v", err)
	}
	if _, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{Prefix: testPrefix}); err == nil {
		t.Fatal("exact configured prefix listing accepted")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindInput || se.Op != "ListObjectsV2" || se.Retryable {
			t.Fatalf("exact configured prefix list error = %#v", err)
		}
	}
	for _, client := range []*Client{env.mirror, env.read} {
		scoped, err := client.ListObjectsV2(ctx, ListObjectsV2Input{Prefix: testPrefix + "/"})
		if err != nil {
			t.Fatalf("scoped ListObjectsV2: %v", err)
		}
		if len(scoped.Contents) == 0 {
			t.Fatal("scoped ListObjectsV2 returned nothing")
		}
		for _, cp := range scoped.CommonPrefixes {
			if !strings.HasPrefix(cp, testPrefix+"/") {
				t.Fatalf("scoped ListObjectsV2 returned sibling common prefix %q", cp)
			}
		}
		for _, obj := range scoped.Contents {
			if !strings.HasPrefix(obj.Key, testPrefix+"/") {
				t.Fatalf("scoped ListObjectsV2 returned out-of-scope key %q", obj.Key)
			}
		}
	}

	// Percent/space/plus/unicode keys are encoded exactly once on request and
	// round-trip through the fake.
	specialKey := testPrefix + "/a%2Fb+c d~é.txt"
	if _, err := env.mirror.PutObject(ctx, specialKey, BytesPayload([]byte("special")), PutOptions{}); err != nil {
		t.Fatalf("special key PutObject: %v", err)
	}
	specialObj, err := env.mirror.GetObject(ctx, specialKey, 100)
	if err != nil {
		t.Fatalf("special key GetObject: %v", err)
	}
	specialData, _ := io.ReadAll(specialObj.Body)
	_ = specialObj.Body.Close()
	if string(specialData) != "special" {
		t.Fatalf("special key body = %q", specialData)
	}

	// Repeated/empty continuation tokens from the server are protocol errors.
	for _, serverToken := range []string{"", "repeat-token"} {
		serverToken := serverToken
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<ListBucketResult><IsTruncated>true</IsTruncated>`+
				func() string {
					if serverToken == "" {
						return ""
					}
					return "<NextContinuationToken>" + serverToken + "</NextContinuationToken>"
				}()+`</ListBucketResult>`)
		}))
		c := newTestClient(t, ts.URL, testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "")
		in := ListObjectsV2Input{Prefix: testPrefix + "/"}
		if serverToken != "" {
			in.ContinuationToken = serverToken
		}
		if _, err := c.ListObjectsV2(ctx, in); err == nil {
			ts.Close()
			t.Fatalf("server token %q was accepted", serverToken)
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindProtocol || se.Retryable {
				ts.Close()
				t.Fatalf("server token %q error = %#v", serverToken, err)
			}
		}
		ts.Close()
	}
	if _, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{Prefix: testPrefix + "/", ContinuationToken: "bad\x01token"}); err == nil {
		t.Fatal("control character continuation token accepted")
	}

	// Bucket prerequisite reads.
	ver, err := env.read.GetBucketVersioning(ctx)
	if err != nil || ver != VersioningEnabled {
		t.Fatalf("GetBucketVersioning = %q, %v", ver, err)
	}
	lock, err := env.read.GetBucketObjectLockConfiguration(ctx)
	if err != nil {
		t.Fatalf("GetBucketObjectLockConfiguration: %v", err)
	}
	if lock.ObjectLockEnabled != "Enabled" || lock.DefaultRetention == nil ||
		lock.DefaultRetention.Mode != "COMPLIANCE" || lock.DefaultRetention.Days != 365 {
		t.Fatalf("object lock = %+v %+v", lock, lock.DefaultRetention)
	}
}

// S-111-4b: virtual-host style against the loopback fake.
func TestS_111_4_VirtualHostStyle(t *testing.T) {
	env := newTestEnv(t)
	// Re-point a client at http://localhost:<port> with virtual-host style.
	ep := strings.Replace(env.fake.URL(), "127.0.0.1", "localhost", 1)
	c := newTestClient(t, ep, testRegion, testBucket, testPrefix, false, testAccessKey, testSecretKey, "")
	c.now = env.fake.Now
	c.lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host != testBucket+".localhost" {
			t.Fatalf("unexpected lookup host %q", host)
		}
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	ctx := context.Background()
	key := testPrefix + "/virtual.txt"
	if _, err := c.PutObject(ctx, key, BytesPayload([]byte("virtual")), PutOptions{}); err != nil {
		t.Fatalf("virtual PutObject: %v", err)
	}
	obj, err := c.GetObject(ctx, key, 100)
	if err != nil {
		t.Fatalf("virtual GetObject: %v", err)
	}
	data, _ := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if string(data) != "virtual" {
		t.Fatalf("virtual body = %q", data)
	}
}
