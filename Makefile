SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.NOTPARALLEL:
export CGO_ENABLED := 0

.PHONY: check fmt-check vet openapi test fmt build race help

check: fmt-check vet openapi test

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

test:
	@echo "==> test"
	@go test ./...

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
	@echo "  check  run formatting, vet, OpenAPI validation and tests"
	@echo "  race   run tests with the race detector (CI-only; needs a C compiler)"
	@echo "  fmt    rewrite Go files with gofmt"
	@echo "  build  build bin/mc"
