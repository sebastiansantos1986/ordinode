// Package core holds the platform-neutral domain model of the MDM server:
// shared types, the Store persistence contract, the service interfaces used
// by every protocol front-end, and small helpers (IDs, secrets, clocks,
// request paths).
//
// Ownership:
//   - types.go, store.go, services.go, platform.go, errors.go, ids.go,
//     clock.go, context.go, paths.go, doc.go and core_test.go are the shared
//     CONTRACT written by the architect. Implementers must not edit them.
//   - service_*.go (and their _test.go files) are owned by implementer #10,
//     who replaces the stubs in service_new.go with the real service layer.
//
// core imports only the standard library. Every other internal package may
// import core; core must never import another internal package.
package core
