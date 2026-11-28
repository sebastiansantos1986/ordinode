// Package contract pins the cross-package API with compile-time assertions
// (see contract_test.go). If `go vet ./...` or `go test ./internal/contract`
// fails after your change, you broke a shared contract: revert the
// signature change and work around it inside your package (document the
// issue in your NOTES.md).
//
// OWNER: architect. Do not edit.
package contract
