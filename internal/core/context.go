package core

import "context"

type actorKey struct{}

// Actor strings recorded in AuditEvent.Actor:
//
//	"api:<APIToken.Name>"  admin API call authenticated with an API token
//	"api:bootstrap"         admin API call authenticated with the bootstrap token
//	"device:<Device.ID>"    a device-initiated protocol request
//	"system"                anything else (default)
const ActorSystem = "system"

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
