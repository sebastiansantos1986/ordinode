package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// NewServices constructs the service layer. Returns an error wrapping
// ErrInvalid if deps.Store is nil.
func NewServices(deps Deps) (*Services, error) {
	if deps.Store == nil {
		return nil, errors.Join(ErrInvalid, errors.New("core.NewServices: Store is required"))
	}
	b := &base{
		store:         deps.Store,
		clock:         deps.Clock,
		ids:           deps.IDs,
		log:           deps.Log,
		platforms:     map[Platform]PlatformCommands{},
		notifiers:     map[Platform]Notifier{},
		notifyTimeout: deps.NotifyTimeout,

		appleProfileIdentifier: deps.AppleEnrollmentProfileIdentifier,
		unenrollTimeout:        deps.UnenrollTimeout,
		reenrollWindow:         deps.ReenrollWindow,

		passwordIterations: deps.PasswordIterations,
		sessionLifetime:    deps.SessionLifetime,
		sessionIdle:        deps.SessionIdleTimeout,

		hooks: append([]EnrollmentHook(nil), deps.EnrollmentHooks...),
	}
	for _, h := range b.hooks {
		if r, ok := h.(CommandDeliveryRenderer); ok && r != nil {
			b.renderers = append(b.renderers, r)
		}
	}
	if b.sessionLifetime <= 0 {
		b.sessionLifetime = DefaultSessionLifetime
	}
	if b.sessionIdle <= 0 {
		b.sessionIdle = DefaultSessionIdleTimeout
	}
	if b.appleProfileIdentifier == "" {
		b.appleProfileIdentifier = DefaultAppleEnrollmentProfileIdentifier
	}
	if b.unenrollTimeout <= 0 {
		b.unenrollTimeout = 72 * time.Hour
	}
	if b.reenrollWindow <= 0 {
		b.reenrollWindow = 24 * time.Hour
	}
	if b.clock == nil {
		b.clock = SystemClock{}
	}
	if b.ids == nil {
		b.ids = RandomIDs{}
	}
	if b.log == nil {
		b.log = slog.Default()
	}
	if b.notifyTimeout <= 0 {
		b.notifyTimeout = 10 * time.Second
	}
	for p, pc := range deps.Platforms {
		if pc != nil {
			b.platforms[p] = pc
		}
	}
	for p, n := range deps.Notifiers {
		if n != nil {
			b.notifiers[p] = n
		}
	}
	devices := &deviceService{b}
	return &Services{
		Devices:     devices,
		Enrollments: &enrollmentService{base: b, devices: devices},
		Commands:    &commandService{b},
		Profiles:    &profileService{b},
		Audit:       &auditService{b},
		APITokens:   &apiTokenService{b},
		Users:       &userService{base: b},
	}, nil
}

// base holds the dependencies shared by every service implementation.
type base struct {
	store         Store
	clock         Clock
	ids           IDGenerator
	log           *slog.Logger
	platforms     map[Platform]PlatformCommands
	notifiers     map[Platform]Notifier
	notifyTimeout time.Duration
	locks         keyedMutex

	appleProfileIdentifier string
	unenrollTimeout        time.Duration
	reenrollWindow         time.Duration

	passwordIterations int
	sessionLifetime    time.Duration
	sessionIdle        time.Duration

	// hooks are Deps.EnrollmentHooks (service_fleet.go).
	hooks []EnrollmentHook
	// renderers are the hooks that also implement CommandDeliveryRenderer
	// (service_command.go, delivery-time secrets).
	renderers []CommandDeliveryRenderer
}

// now returns the current UTC time truncated to microseconds (the precision
// every Store guarantees).
func (b *base) now() time.Time {
	return b.clock.Now().UTC().Truncate(time.Microsecond)
}

func (b *base) newID() string { return b.ids.NewID() }

// audit records an event; failures are logged (the state change already
// happened and must not be reported as failed).
func (b *base) audit(ctx context.Context, action, targetType, targetID string, details map[string]string) {
	e := &AuditEvent{
		ID:         b.newID(),
		Time:       b.now(),
		Actor:      ActorFromContext(ctx),
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
	}
	if len(details) > 0 {
		e.Details = make(map[string]string, len(details))
		for k, v := range details {
			if v != "" {
				e.Details[k] = RedactInstallTickets(v)
			}
		}
		if len(e.Details) == 0 {
			e.Details = nil
		}
	}
	if err := b.store.AddAuditEvent(ctx, e); err != nil {
		b.log.Warn("audit event not recorded", "action", action, "target_type", targetType, "target_id", targetID, "err", err)
	}
}

// notify wakes the device via its platform's Notifier, if any. Errors are
// logged only. The call is bounded by notifyTimeout and is not canceled
// when the caller's context is (the command is already queued).
func (b *base) notify(ctx context.Context, d *Device) {
	if d == nil {
		return
	}
	n := b.notifiers[d.Platform]
	if n == nil {
		return
	}
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.notifyTimeout)
	defer cancel()
	err := n.Notify(nctx, d)
	if err == nil {
		return
	}
	var ti interface{ TokenInvalid() bool }
	if errors.As(err, &ti) && ti.TokenInvalid() {
		b.log.Warn("push token rejected as invalid; clearing it", "device_id", d.ID, "platform", d.Platform, "err", err)
		b.clearPushToken(context.WithoutCancel(ctx), d)
		return
	}
	b.log.Warn("device notification failed", "device_id", d.ID, "platform", d.Platform, "err", err)
}

// clearPushToken forgets the APNs token of d after the push service
// reported it invalid, so that no further pushes are attempted until the
// device sends a new TokenUpdate. The caller must NOT hold the device lock.
// A token that changed in the meantime (new TokenUpdate) is kept.
func (b *base) clearPushToken(ctx context.Context, d *Device) {
	if d.Apple == nil {
		return
	}
	unlock := b.locks.lock(deviceLockKey(d.ID))
	defer unlock()
	cur, err := b.store.GetDevice(ctx, d.ID)
	if err != nil {
		b.log.Warn("clear push token: device lookup failed", "device_id", d.ID, "err", err)
		return
	}
	if cur.Apple == nil || len(cur.Apple.Token) == 0 || !bytes.Equal(cur.Apple.Token, d.Apple.Token) {
		return
	}
	cur.Apple.Token = nil
	cur.Apple.PushMagic = ""
	cur.UpdatedAt = b.now()
	if err := b.store.UpdateDevice(ctx, cur); err != nil {
		b.log.Warn("clear push token failed", "device_id", d.ID, "err", err)
		return
	}
	b.audit(ctx, "device.push_token_invalid", "device", d.ID, map[string]string{"platform": string(cur.Platform)})
}

// wrapInvalid makes sure err matches ErrInvalid (keeps ErrNotImplemented
// from not-yet-implemented platform packages recognizable).
func wrapInvalid(what string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotImplemented) {
		return fmt.Errorf("%s: %w", what, err)
	}
	return fmt.Errorf("%s: %w: %v", what, ErrInvalid, err)
}

func timePtr(t time.Time) *time.Time { return &t }

// deliverableStatuses are the statuses eligible for delivery.
var deliverableStatuses = []CommandStatus{CommandQueued, CommandSent, CommandNotNow}

// ---------------------------------------------------------------------------
// keyedMutex: per-key mutual exclusion (in-process). Used to serialize
// read-modify-write sequences on one device (command queue, assignments,
// device row) and enrollment of one identifier.

type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*keyedEntry
}

type keyedEntry struct {
	mu   sync.Mutex
	refs int
}

// lock acquires the lock for key and returns its release function.
func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyedEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &keyedEntry{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}

func deviceLockKey(id string) string { return "device:" + id }
