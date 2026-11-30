# OWNER: implementer #12.
GO          ?= go
BIN         ?= bin/ordinode
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PGX_VERSION ?= v5.7.2
LDFLAGS     := -s -w -X main.version=$(VERSION)

# The postgres build uses a private copy of go.mod so the repository's
# go.mod/go.sum stay free of third-party modules.
PG_MODFILE  := bin/go.postgres.mod

.PHONY: all build build-postgres test vet fmt check run docker clean

all: check build

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/ordinode

# Requires network access to fetch the pgx driver (not available in the dev sandbox).
build-postgres:
	@mkdir -p bin
	cp go.mod $(PG_MODFILE)
	@if [ -f go.sum ]; then cp go.sum bin/go.postgres.sum; else : > bin/go.postgres.sum; fi
	$(GO) get -modfile=$(PG_MODFILE) github.com/jackc/pgx/v5/stdlib@$(PGX_VERSION)
	$(GO) build -modfile=$(PG_MODFILE) -tags postgres -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/ordinode

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

check: vet test
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

# Development server: in-memory store, plain HTTP on :8080.
run: build
	MDM_SERVER_URL=$${MDM_SERVER_URL:-http://localhost:8080} \
	MDM_ADMIN_TOKEN=$${MDM_ADMIN_TOKEN:-dev-admin-token-change-me} \
	MDM_LOG_LEVEL=$${MDM_LOG_LEVEL:-debug} \
	./$(BIN)

docker:
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) --build-arg PGX_VERSION=$(PGX_VERSION) -t ordinode:$(VERSION) .

clean:
	rm -rf bin data
