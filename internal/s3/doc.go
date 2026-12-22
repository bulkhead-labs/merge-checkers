// Package s3 is a small, standard-library-only S3 client used by the
// optional event-log mirror. It implements AWS Signature Version 4
// (HMAC-SHA256) and only the operations the mirror and read-only verifier
// need. It never reads credentials or configuration from the environment,
// never follows redirects or environment proxies, and performs one signed
// request attempt per call so callers own retry policy.
//
// The client exposes no delete, bucket-policy, retention-change, legal-hold
// or governance-bypass operations. Credentials are supplied through a
// redacted CredentialsSource seam and are cleared when the client closes.
package s3
