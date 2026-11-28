package core

import (
	"errors"
	"fmt"
)

// Sentinel errors. Implementations wrap them with context using
// fmt.Errorf("...: %w", ErrX); callers test with errors.Is.
//
// HTTP mapping used by internal/api (and recommended elsewhere):
//
//	ErrNotFound       -> 404 not_found
//	ErrConflict       -> 409 conflict
//	ErrInvalid        -> 400 bad_request
//	ErrUnauthorized   -> 401 unauthorized (ErrTokenInvalid also matches this)
//	ErrNotImplemented -> 501 not_implemented
//	anything else     -> 500 internal
var (
	// ErrNotFound: the referenced entity does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict: a uniqueness constraint would be violated, or the entity
	// is in a state that does not allow the operation.
	ErrConflict = errors.New("conflict")
	// ErrInvalid: caller supplied invalid or unsupported arguments.
	ErrInvalid = errors.New("invalid argument")
	// ErrUnauthorized: authentication or device identity check failed.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrTokenInvalid: enrollment token unknown, revoked, expired, exhausted,
	// or for another platform. errors.Is(ErrTokenInvalid, ErrUnauthorized)
	// is true.
	ErrTokenInvalid = fmt.Errorf("%w: enrollment token invalid, revoked, expired or exhausted", ErrUnauthorized)
	// ErrNotImplemented is returned by architect stubs. It is identical to
	// errors.ErrUnsupported so that leaf packages (plist, cms) that do not
	// import core return the same sentinel. Finished implementations must
	// never return it for implemented functionality.
	ErrNotImplemented = errors.ErrUnsupported
)
