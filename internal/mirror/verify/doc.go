// Package verify implements the host-side read-only mirror verification core
// used by `mc audit verify --mirror` and mc doctor --host (bucket checks).
// It has no CLI, secret loading, environment or database wiring: callers pass
// a validated read-only S3 client, a key layout, and a Postgres snapshot
// source. All inputs (S3 objects, listings, manifests, anchors, Parquet) are
// treated as hostile and fail closed with closed-set reason codes.
package verify
