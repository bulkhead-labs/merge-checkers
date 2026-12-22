// Package mirror holds the optional real-stack event-log mirror e2e tests.
//
// The tests live behind the `mirrore2e` build tag and run through
// `make e2e-mirror` / scripts/mirror-e2e.sh (Docker required). Without the
// tag this package is intentionally empty so `go test ./...` and `make e2e`
// never require Docker, MinIO/Silo or ClickHouse.
package mirror
