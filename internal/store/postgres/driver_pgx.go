//go:build postgres

// This is the ONLY file in the repository that imports a third-party module.
// Build with: go get github.com/jackc/pgx/v5@latest && go build -tags postgres ./cmd/mdmserver
// Never run `go mod tidy` in the default environment (it would try to fetch it).

package postgres

import _ "github.com/jackc/pgx/v5/stdlib" // registers database/sql driver "pgx"
