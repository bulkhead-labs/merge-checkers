package s3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

// S-111-5: multipart lifecycle, validation, embedded errors and no hidden retry.
func TestS_111_5_MultipartLifecycle(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := testPrefix + "/segments/date=2026-12-22/seg-1.parquet"
	partsData := [][]byte{[]byte("hello "), []byte("multipart "), []byte("world")}

	uploadID, err := env.mirror.CreateMultipartUpload(ctx, key, PutOptions{
		IfNoneMatch: "*",
		ContentType: "application/octet-stream",
		Metadata:    map[string]string{"mc-segment-id": "seg-1"},
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if uploadID == "" {
		t.Fatal("empty upload id")
	}
	var completed []CompletedPart
	for i, data := range partsData {
		part, err := env.mirror.UploadPart(ctx, key, uploadID, i+1, BytesPayload(data))
		if err != nil {
			t.Fatalf("UploadPart %d: %v", i+1, err)
		}
		if part.PartNumber != i+1 || part.ETag == "" {
			t.Fatalf("UploadPart result = %+v", part)
		}
		completed = append(completed, part)
	}

	// ListParts pagination.
	page1, err := env.mirror.ListParts(ctx, key, uploadID, ListPartsInput{MaxParts: 2})
	if err != nil {
		t.Fatalf("ListParts page1: %v", err)
	}
	if !page1.IsTruncated || len(page1.Parts) != 2 || page1.NextPartNumberMarker != 2 {
		t.Fatalf("ListParts page1 = %+v", page1)
	}
	page2, err := env.mirror.ListParts(ctx, key, uploadID, ListPartsInput{PartNumberMarker: page1.NextPartNumberMarker, MaxParts: 2})
	if err != nil {
		t.Fatalf("ListParts page2: %v", err)
	}
	if page2.IsTruncated || len(page2.Parts) != 1 || page2.Parts[0].PartNumber != 3 || page2.Parts[0].Size != int64(len(partsData[2])) {
		t.Fatalf("ListParts page2 = %+v", page2)
	}

	// ListMultipartUploads is not granted to mirror, but works for admin.
	if _, err := env.mirror.ListMultipartUploads(ctx, testPrefix+"/"); err == nil {
		t.Fatal("mirror ListMultipartUploads succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != http.StatusForbidden || se.Code != "AccessDenied" || se.Retryable {
			t.Fatalf("mirror ListMultipartUploads error = %#v", err)
		}
	}
	uploads, err := env.admin.ListMultipartUploads(ctx, testPrefix+"/")
	if err != nil {
		t.Fatalf("admin ListMultipartUploads: %v", err)
	}
	if len(uploads.Uploads) != 1 || uploads.Uploads[0].UploadID != uploadID || uploads.Uploads[0].Key != key {
		t.Fatalf("ListMultipartUploads = %+v", uploads)
	}

	// Complete assembles in order and removes the upload.
	result, err := env.mirror.CompleteMultipartUpload(ctx, key, uploadID, completed)
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if result.ETag == "" || result.VersionID == "" {
		t.Fatalf("Complete result = %+v", result)
	}
	obj, err := env.mirror.GetObject(ctx, key, 1024)
	if err != nil {
		t.Fatalf("GetObject after complete: %v", err)
	}
	got, _ := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if !bytes.Equal(got, bytes.Join(partsData, nil)) {
		t.Fatalf("assembled bytes = %q", got)
	}
	if obj.ETag != result.ETag || obj.Metadata["mc-segment-id"] != "seg-1" {
		t.Fatalf("object after complete = %+v", obj)
	}
	if uploads, err := env.admin.ListMultipartUploads(ctx, testPrefix+"/"); err != nil || len(uploads.Uploads) != 0 {
		t.Fatalf("upload still listed after complete: %+v, %v", uploads, err)
	}
	// Double complete -> NoSuchUpload.
	if _, err := env.mirror.CompleteMultipartUpload(ctx, key, uploadID, completed); err == nil {
		t.Fatal("double complete succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 404 || se.Code != "NoSuchUpload" || !se.IsNotFound() || se.IsRetryable() {
			t.Fatalf("double complete error = %#v", err)
		}
	}

	// Wrong ETag / missing part / wrong upload / wrong key validation.
	uploadID2, err := env.mirror.CreateMultipartUpload(ctx, testPrefix+"/segments/other.parquet", PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := env.mirror.UploadPart(ctx, testPrefix+"/segments/other.parquet", uploadID2, 1, BytesPayload([]byte("part")))
	if err != nil {
		t.Fatal(err)
	}
	wrong := p1
	wrong.ETag = `"deadbeef"`
	if _, err := env.mirror.CompleteMultipartUpload(ctx, testPrefix+"/segments/other.parquet", uploadID2, []CompletedPart{wrong}); err == nil {
		t.Fatal("wrong ETag complete succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 400 || se.Code != "InvalidPart" || se.Retryable {
			t.Fatalf("wrong ETag error = %#v", err)
		}
	}
	if _, err := env.mirror.CompleteMultipartUpload(ctx, testPrefix+"/segments/other.parquet", uploadID2, []CompletedPart{{PartNumber: 2, ETag: p1.ETag}}); err == nil {
		t.Fatal("missing part complete succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 400 || se.Code != "InvalidPart" {
			t.Fatalf("missing part error = %#v", err)
		}
	}
	if _, err := env.mirror.CompleteMultipartUpload(ctx, testPrefix+"/segments/other.parquet", "upload-missing", []CompletedPart{p1}); err == nil {
		t.Fatal("wrong upload id complete succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 404 || se.Code != "NoSuchUpload" {
			t.Fatalf("wrong upload error = %#v", err)
		}
	}
	if _, err := env.mirror.CompleteMultipartUpload(ctx, testPrefix+"/segments/wrong-key.parquet", uploadID2, []CompletedPart{p1}); err == nil {
		t.Fatal("wrong key complete succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 404 || se.Code != "NoSuchUpload" {
			t.Fatalf("wrong key error = %#v", err)
		}
	}
	if err := env.mirror.AbortMultipartUpload(ctx, testPrefix+"/segments/other.parquet", uploadID2); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	if _, ok := env.fake.Latest(testPrefix + "/segments/other.parquet"); ok {
		t.Fatal("abort created an object")
	}
	if err := env.mirror.AbortMultipartUpload(ctx, testPrefix+"/segments/other.parquet", uploadID2); err == nil {
		t.Fatal("abort of missing upload succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 404 || se.Code != "NoSuchUpload" {
			t.Fatalf("abort missing error = %#v", err)
		}
	}

	// Client-side validation rejects bad part lists before sending.
	before := env.fake.RequestCount()
	if _, err := env.mirror.CompleteMultipartUpload(ctx, key, uploadID, nil); err == nil {
		t.Fatal("empty parts accepted")
	}
	if _, err := env.mirror.CompleteMultipartUpload(ctx, key, uploadID, []CompletedPart{
		{PartNumber: 2, ETag: `"a"`}, {PartNumber: 1, ETag: `"b"`},
	}); err == nil {
		t.Fatal("non-increasing parts accepted")
	}
	if _, err := env.mirror.UploadPart(ctx, key, uploadID, 0, BytesPayload([]byte("x"))); err == nil {
		t.Fatal("part number 0 accepted")
	}
	if _, err := env.mirror.UploadPart(ctx, key, uploadID, 10001, BytesPayload([]byte("x"))); err == nil {
		t.Fatal("part number 10001 accepted")
	}
	if env.fake.RequestCount() != before {
		t.Fatal("invalid multipart inputs reached the server")
	}

	// Complete response with HTTP 200 and embedded Error XML is a failure.
	key3 := testPrefix + "/segments/embedded.parquet"
	uploadID3, err := env.mirror.CreateMultipartUpload(ctx, key3, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	part3, err := env.mirror.UploadPart(ctx, key3, uploadID3, 1, BytesPayload([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	env.fake.Inject("CompleteMultipartUpload", s3fake.Failure{EmbeddedError: true, Code: "InternalError"})
	if _, err := env.mirror.CompleteMultipartUpload(ctx, key3, uploadID3, []CompletedPart{part3}); err == nil {
		t.Fatal("embedded 200 Error accepted as success")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 200 || se.Code != "InternalError" || !se.IsRetryable() {
			t.Fatalf("embedded error = %#v", err)
		}
	}
	if len(env.fake.Uploads()) != 1 || env.fake.Uploads()[0].UploadID != uploadID3 {
		t.Fatalf("upload lost after embedded error: %+v", env.fake.Uploads())
	}
	if err := env.mirror.AbortMultipartUpload(ctx, key3, uploadID3); err != nil {
		t.Fatal(err)
	}

	// Failure after storing a part leaves partial parts until abort.
	key4 := testPrefix + "/segments/partial.parquet"
	uploadID4, err := env.mirror.CreateMultipartUpload(ctx, key4, PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	env.fake.Inject("UploadPart", s3fake.Failure{AfterStore: true, Status: http.StatusInternalServerError, Code: "InternalError"})
	if _, err := env.mirror.UploadPart(ctx, key4, uploadID4, 1, BytesPayload([]byte("partial"))); err == nil {
		t.Fatal("injected part failure succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != 500 || se.Code != "InternalError" || !se.IsRetryable() {
			t.Fatalf("part failure = %#v", err)
		}
	}
	foundPart := false
	for _, u := range env.fake.Uploads() {
		if u.UploadID == uploadID4 && len(u.Parts) == 1 && u.Parts[0].PartNumber == 1 {
			foundPart = true
		}
	}
	if !foundPart {
		t.Fatalf("partial part not retained after injected part failure: %+v", env.fake.Uploads())
	}
	if err := env.mirror.AbortMultipartUpload(ctx, key4, uploadID4); err != nil {
		t.Fatalf("abort partial upload: %v", err)
	}
	if len(env.fake.Uploads()) != 0 {
		t.Fatalf("uploads remain after abort: %+v", env.fake.Uploads())
	}

	// One signed attempt, no hidden retries, and caller retry works.
	key5 := testPrefix + "/segments/retry.parquet"
	env.fake.Inject("PutObject", s3fake.Failure{Status: http.StatusServiceUnavailable, Code: "SlowDown", RetryAfter: "1"})
	countBefore := env.fake.RequestCount()
	if _, err := env.mirror.PutObject(ctx, key5, BytesPayload([]byte("one")), PutOptions{}); err == nil {
		t.Fatal("injected 503 succeeded")
	} else {
		var se *Error
		if !errors.As(err, &se) || !se.IsRetryable() || se.RetryAfter <= 0 {
			t.Fatalf("503 error = %#v", err)
		}
	}
	if diff := env.fake.RequestCount() - countBefore; diff != 1 {
		t.Fatalf("one call made %d requests, want 1", diff)
	}
	if _, err := env.mirror.PutObject(ctx, key5, BytesPayload([]byte("one")), PutOptions{}); err != nil {
		t.Fatalf("caller retry failed: %v", err)
	}
	if diff := env.fake.RequestCount() - countBefore; diff != 2 {
		t.Fatalf("retry total requests = %d, want 2", diff)
	}

	// Conditional multipart complete respects write-once.
	uploadID6, err := env.mirror.CreateMultipartUpload(ctx, key5, PutOptions{IfNoneMatch: "*"})
	if err != nil {
		t.Fatal(err)
	}
	part6, err := env.mirror.UploadPart(ctx, key5, uploadID6, 1, BytesPayload([]byte("overwrite")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.mirror.CompleteMultipartUpload(ctx, key5, uploadID6, []CompletedPart{part6}); err == nil {
		t.Fatal("conditional complete overwrote existing object")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Status != http.StatusPreconditionFailed || !se.IsConditional() {
			t.Fatalf("conditional complete error = %#v", err)
		}
	}
	latest, ok := env.fake.Latest(key5)
	if !ok || string(latest.Data) != "one" {
		t.Fatalf("existing bytes changed by conditional complete: %+v", latest)
	}
	if err := env.mirror.AbortMultipartUpload(ctx, key5, uploadID6); err != nil {
		t.Fatal(err)
	}
}
