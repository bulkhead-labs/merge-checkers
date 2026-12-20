SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.NOTPARALLEL:
export CGO_ENABLED := 0

.PHONY: check fmt-check vet openapi sqlc sqlc-check test fmt build race help

check: fmt-check vet openapi sqlc-check test

fmt-check:
	@echo "==> fmt"
	@files="$$(gofmt -l .)"; \
	if [ -n "$$files" ]; then \
		echo "unformatted Go files:"; \
		echo "$$files"; \
		exit 1; \
	fi

vet:
	@echo "==> vet"
	@go vet ./...

openapi:
	@echo "==> openapi"
	@go test ./api -run '^TestS_9_3_'

sqlc:
	@echo "==> sqlc"
	@go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate

sqlc-check:
	@echo "==> sqlc-check"
	@go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 diff

test:
	@echo "==> test"
	@go test -json ./... | go run ./internal/tools/noskip

fmt:
	gofmt -w .

build:
	@mkdir -p bin
	@go build -trimpath -o bin/mc ./cmd/mc

race:
	@c="$$(go env | sed -n 's/^C''C=//p' | tr -d "'")"; \
	if [ -z "$$c" ] || ! command -v "$$c" >/dev/null 2>&1; then \
		echo "make race needs a C compiler and is CI-only (the build VM has none)"; \
		exit 1; \
	fi
	@CGO_ENABLED=1 go test -race ./...

help:
	@echo "Targets:"
	@echo "  check  run formatting, vet, OpenAPI validation, sqlc drift and tests"
	@echo "  sqlc   regenerate sqlc queries (pinned v1.31.1)"
	@echo "  race   run tests with the race detector (CI-only; needs a C compiler)"
	@echo "  fmt    rewrite Go files with gofmt"
	@echo "  build  build bin/mc"
