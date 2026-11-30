package core

import "context"

type actorKey struct{}

type clientIPKey struct{}

// Actor strings recorded in AuditEvent.Actor:
//
//	"api:bootstrap"         admin API call authenticated with the bootstrap token
//	"api:token:<id>"        admin API call authenticated with an API token
//	"user:<User.ID>"        console user (session cookie); also the actor of
//	                        that account's own sign-in, failed sign-in and
//	                        lockout events
//	"anonymous"             unauthenticated request (e.g. a sign-in attempt
//	                        for an unknown username)
//	"device:<Device.ID>"    a device-initiated protocol request
//	"system"                anything else (default)
const (
	ActorSystem    = "system"
	ActorAnonymous = "anonymous"
)

// UserActor returns the audit actor of a console user.
func UserActor(userID string) string { return "user:" + userID }

// WithActor returns a context carrying the actor used for audit events.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// ActorFromContext returns the actor set by WithActor, or ActorSystem.
func ActorFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(actorKey{}).(string); ok && v != "" {
		return v
	}
	return ActorSystem
}

// WithClientIP returns a context carrying the client IP address of the
// request; UserService records it in sign-in audit events.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// ClientIPFromContext returns the IP set by WithClientIP, or "".
func ClientIPFromContext(ctx context.Context) string {
	v, _ := ctx.Value(clientIPKey{}).(string)
	return v
}
