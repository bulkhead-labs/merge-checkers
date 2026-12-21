// This module boundary keeps seeded base/*.go files and fixture data out of
// the root module's `go test ./...` and `go vet ./...` package patterns.
// Evals are inert data, not Go packages.
module github.com/bulkhead-labs/merge-checkers/evals

go 1.27.5
