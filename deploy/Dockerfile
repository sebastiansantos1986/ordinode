# syntax=docker/dockerfile:1
#
# Multi-stage build of the Ordinode server with the PostgreSQL driver compiled in.
#
#   docker build -f deploy/Dockerfile -t ordinode .
#
# NOTE: the build stage needs network access: it runs `go get` to fetch the
# pgx driver (github.com/jackc/pgx/v5), the only third-party module, which is
# not vendored in the repository. go.mod in the repository is not modified.

ARG GO_VERSION=1.24

FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
ARG PGX_VERSION=v5.7.2
ARG VERSION=dev

COPY . .
RUN go get github.com/jackc/pgx/v5/stdlib@${PGX_VERSION} \
 && go build -trimpath -tags postgres \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/ordinode ./cmd/ordinode \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ordinode /usr/local/bin/ordinode
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV MDM_LISTEN_ADDR=:8080 \
    MDM_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/ordinode"]
