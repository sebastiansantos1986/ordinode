# OWNER: implementer #12 may extend; keep these targets working.
GO      ?= go
BIN     ?= bin/mdmserver
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build build-postgres test vet fmt check run clean

all: check build

build:
	$(GO) build -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/mdmserver

# Requires network access to fetch the pgx driver (not available in the dev sandbox).
build-postgres:
	$(GO) get github.com/jackc/pgx/v5@latest
	$(GO) build -tags postgres -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/mdmserver

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

check: vet test
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

run: build
	MDM_SERVER_URL=$${MDM_SERVER_URL:-http://localhost:8080} ./$(BIN)

clean:
	rm -rf bin data
