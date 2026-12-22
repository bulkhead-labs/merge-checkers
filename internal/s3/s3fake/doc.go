// Package s3fake is an in-process loopback-only S3 test double for the event
// log mirror client and format/verify tests. It is never linked into cmd/mc.
//
// It implements buckets, versioning/object-lock with default Compliance
// retention, conditional writes, ListObjectsV2, multipart upload lifecycle,
// role/prefix permission enforcement, failure injection and redacted request
// capture. Small multipart parts are allowed even though real S3/MinIO may
// enforce a 5 MiB non-final minimum; MinIO compatibility is tested by the
// separate M4 pipeline.
package s3fake
