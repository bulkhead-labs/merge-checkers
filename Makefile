SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.NOTPARALLEL:
export CGO_ENABLED := 0

.PHONY: check fmt-check vet openapi sqlc sqlc-check api-gen api-check web-deps web web-api-gen web-check web-e2e-deps web-e2e-check test e2e e2e-browser e2e-browser-check e2e-mirror random-steps pr-ready fmt build play race help

OAPI_CODEGEN := github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0

check: fmt-check vet openapi sqlc-check api-check web-check web-e2e-check test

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
	@go vet -tags e2e ./e2e/...
	@go vet -tags mirrore2e ./e2e/mirror/...

openapi:
	@echo "==> openapi"
	@go test ./api -run '^TestS_9_3_'

sqlc:
	@echo "==> sqlc"
	@go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate

sqlc-check:
	@echo "==> sqlc-check"
	@go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 diff

api-gen:
	@echo "==> api-gen"
	@go run $(OAPI_CODEGEN) -config api/oapi-codegen.yaml api/openapi.yaml

api-check:
	@echo "==> api-check"
	@tmp="$$(mktemp)"; cfg="$$(mktemp)"; trap 'rm -f "$$tmp" "$$cfg"' EXIT; \
	sed "s|^output: .*|output: $$tmp|" api/oapi-codegen.yaml > "$$cfg"; \
	go run $(OAPI_CODEGEN) -config "$$cfg" api/openapi.yaml; \
	if ! cmp -s "$$tmp" internal/api/apigen/apigen.gen.go; then \
		echo "generated API code is out of date; run make api-gen"; \
		diff -u internal/api/apigen/apigen.gen.go "$$tmp" || true; \
		exit 1; \
	fi

web-deps:
	@echo "==> web-deps"
	@cd web && npm ci --ignore-scripts --no-audit --no-fund

web: web-deps
	@echo "==> web"
	@cd web && npm run build
	@mkdir -p internal/webui/assets
	@rm -rf internal/webui/assets/assets internal/webui/assets/index.html
	@cp web/dist/index.html internal/webui/assets/index.html
	@cp -R web/dist/assets internal/webui/assets/assets

web-api-gen: web-deps
	@echo "==> web-api-gen"
	@cd web && npm run api:gen

web-check: web-deps
	@echo "==> web-check"
	@tmp="$$(mktemp)"; trap 'rm -f "$$tmp"' EXIT; \
	(cd web && ./node_modules/.bin/openapi-typescript ../api/openapi.yaml -o "$$tmp"); \
	if ! cmp -s "$$tmp" web/src/api/schema.d.ts; then \
		echo "generated TypeScript API types are out of date; run make web-api-gen"; \
		diff -u web/src/api/schema.d.ts "$$tmp" || true; \
		exit 1; \
	fi
	@cd web && npm run typecheck
	@cd web && npm run test
	@tmp="$$(mktemp)"; trap 'rm -f "$$tmp"' EXIT; \
	(cd web && MC_WALK_SEEDS=999999937 ./node_modules/.bin/vitest list _random_steps --json="$$tmp"); \
	go run ./internal/tools/walkguard -list "$$tmp" -root . -sentinel 999999937

web-e2e-deps:
	@echo "==> web-e2e-deps"
	@cd e2e/web && npm ci --ignore-scripts --no-audit --no-fund

web-e2e-check: web-e2e-deps
	@echo "==> web-e2e-check"
	@cd e2e/web && ./node_modules/.bin/tsc --noEmit

test:
	@echo "==> test"
	@go test -json ./... | go run ./internal/tools/noskip -max-test-time 120s

e2e-browser-check:
	@v="$(if $(MC_E2E_BROWSER),$(MC_E2E_BROWSER),chromium)"; \
	case "$$v" in chromium|firefox|webkit|brave) ;; *) echo "MC_E2E_BROWSER=$$v is not supported; allowed values: chromium, firefox, webkit, brave" >&2; exit 1;; esac

e2e: e2e-browser-check web web-e2e-deps
	@echo "==> e2e"
	@MC_E2E_BROWSER="$(if $(MC_E2E_BROWSER),$(MC_E2E_BROWSER),chromium)" go test -tags e2e -count=1 -timeout 20m -json ./e2e/... | go run ./internal/tools/noskip

e2e-browser: e2e-browser-check web web-e2e-deps
	@echo "==> e2e-browser"
	@MC_E2E_BROWSER="$(if $(MC_E2E_BROWSER),$(MC_E2E_BROWSER),chromium)" MC_E2E_ONLY_BROWSER=1 go test -tags e2e -count=1 -timeout 20m -json ./e2e/... | go run ./internal/tools/noskip

e2e-mirror:
	@echo "==> e2e-mirror"
	@scripts/mirror-e2e.sh

random-steps:
	@if [ -z "$(WALK_TEST)" ] || [ -z "$(WALK_SEEDS)" ] || [ -z "$(WALK_REPORT)" ]; then \
		echo "usage: make random-steps WALK_TEST=<file> WALK_SEEDS=<start>-<end> WALK_REPORT=<file>" >&2; exit 2; \
	fi
	@echo "==> random-steps $(WALK_TEST) seeds $(WALK_SEEDS)"
	@cd web && MC_WALK_SEEDS="$(WALK_SEEDS)" ./node_modules/.bin/vitest run "$(WALK_TEST)" --reporter=default --reporter=json --outputFile.json="$(WALK_REPORT)"

pr-ready:
	@go run ./internal/tools/prready --pr "$(PR)"

fmt:
	gofmt -w .

build: web
	@mkdir -p bin
	@go build -trimpath -o bin/mc ./cmd/mc

play: build
	@echo "==> play"
	@./bin/mc play $(ARGS)

race:
	@c="$$(go env | sed -n 's/^C''C=//p' | tr -d "'")"; \
	if [ -z "$$c" ] || ! command -v "$$c" >/dev/null 2>&1; then \
		echo "make race needs a C compiler and is CI-only"; \
		exit 1; \
	fi
	@CGO_ENABLED=1 go test -race ./...

help:
	@echo "Targets:"
	@echo "  check  run formatting, vet, OpenAPI validation, sqlc drift, oapi-codegen drift, web-check and tests"
	@echo "  sqlc   regenerate sqlc queries (pinned v1.31.1)"
	@echo "  api-gen  regenerate the API server/models/client (pinned oapi-codegen v2.9.0)"
	@echo "  web-deps  install UI dependencies with npm ci --ignore-scripts"
	@echo "  web    build the Vite UI and sync it into internal/webui/assets"
	@echo "  web-api-gen  regenerate the TypeScript API types (pinned openapi-typescript)"
	@echo "  web-check  check TypeScript API type drift, tsc --noEmit and Vitest unit tests"
	@echo "  web-e2e-deps  install Playwright e2e dependencies with npm ci --ignore-scripts"
	@echo "  web-e2e-check  typecheck the Playwright e2e tests with tsc --noEmit (no browser)"
	@echo "  e2e    build the UI and run the real-stack e2e tests locally through mc dev (includes M1 and M2 browser Playwright); set MC_E2E_BROWSER=chromium|firefox|webkit|brave"
	@echo "  e2e-browser  build the UI and run only the browser e2e tests selected for MC_E2E_BROWSER (brave also needs MC_E2E_BRAVE_PATH=/abs/path/to/brave)"
	@echo "  e2e-mirror  optional real Silo + ClickHouse mirror pipeline e2e (container runtime required; run one heavy job at a time)"
	@echo "  random-steps  run one random-step test with extra seeds from the head (WALK_TEST, WALK_SEEDS, WALK_REPORT)"
	@echo "  pr-ready  check a PR is ready for review on its head, run checks, web random steps and path-filtered e2e, print the paste block (PR=<n>)"
	@echo "  race   run tests with the race detector (CI-only; needs a C compiler)"
	@echo "  fmt    rewrite Go files with gofmt"
	@echo "  build  build bin/mc (depends on web)"
	@echo "  play   build the UI and bin/mc, then run the mc play local playground (ARGS passes flags)"
