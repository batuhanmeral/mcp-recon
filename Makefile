GO ?= go

.PHONY: build test lint check fmt
build:
	$(GO) build -trimpath -o bin/mcp-recon ./cmd/mcp-recon

test:
	$(GO) test -race -count=1 ./...

lint:
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; exit 1)
	$(GO) vet ./...

check: lint test build

fmt:
	gofmt -w cmd internal
