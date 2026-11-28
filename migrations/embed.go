// Package migrations embeds the PostgreSQL schema migrations.
//
// OWNER: implementer #9. Files are named NNNN_description.sql and applied in
// lexical order, each in its own transaction, recording the file name in
// schema_migrations(version). Never edit an applied migration; add a new file.
package migrations

import "embed"

// FS contains every *.sql migration at its root.
//
//go:embed *.sql
var FS embed.FS
