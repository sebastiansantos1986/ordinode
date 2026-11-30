package core

import (
	"context"
	"fmt"
	"strings"
)

type auditService struct{ *base }

// Record implements AuditService.
func (s *auditService) Record(ctx context.Context, e AuditEvent) error {
	if strings.TrimSpace(e.Action) == "" {
		return fmt.Errorf("audit: action required: %w", ErrInvalid)
	}
	if e.ID == "" {
		e.ID = s.newID()
	}
	if e.Time.IsZero() {
		e.Time = s.now()
	} else {
		e.Time = e.Time.UTC()
	}
	if e.Actor == "" {
		e.Actor = ActorFromContext(ctx)
	}
	if e.Details != nil {
		d := make(map[string]string, len(e.Details))
		for k, v := range e.Details {
			d[k] = RedactInstallTickets(v) // never an install ticket in the audit log
		}
		e.Details = d
	}
	if err := s.store.AddAuditEvent(ctx, &e); err != nil {
		return fmt.Errorf("audit: record: %w", err)
	}
	return nil
}

// List implements AuditService.
func (s *auditService) List(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	f.Page = f.Page.Normalize()
	return s.store.ListAuditEvents(ctx, f)
}
