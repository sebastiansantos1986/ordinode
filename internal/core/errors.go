package core

import (
	"errors"
	"fmt"
	"time"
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

// ErrLocked: a console account is temporarily locked after too many failed
// sign-ins. errors.Is(ErrLocked, ErrUnauthorized) is true. UserService
// returns it wrapped in a *LockedError carrying the unlock time.
var ErrLocked = fmt.Errorf("%w: account temporarily locked after too many failed sign-ins", ErrUnauthorized)

// LockedError reports a locked account and when it unlocks.
type LockedError struct {
	Until time.Time
}

func (e *LockedError) Error() string {
	return ErrLocked.Error() + " until " + e.Until.UTC().Format(time.RFC3339)
}

// Unwrap makes errors.Is(err, ErrLocked) and errors.Is(err, ErrUnauthorized) work.
func (e *LockedError) Unwrap() error { return ErrLocked }

// PublicError is an error whose message is meant for the admin as is (no
// package prefix, no ": conflict" suffix); errors.Is still finds Kind (one
// of the sentinels above), so the API maps it to the right status.
type PublicError struct {
	Msg  string
	Kind error
}

func (e *PublicError) Error() string { return e.Msg }
func (e *PublicError) Unwrap() error { return e.Kind }

// Publicf returns a PublicError of kind with a formatted message.
func Publicf(kind error, format string, args ...any) error {
	return &PublicError{Msg: fmt.Sprintf(format, args...), Kind: kind}
}
