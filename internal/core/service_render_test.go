package core

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
)

// renderHook is an EnrollmentHook that also renders commands at delivery.
type renderHook struct {
	svc   *Services
	calls int
}

func (h *renderHook) DeviceEnrolled(context.Context, *Device) error { return nil }

func (h *renderHook) RenderCommandForDelivery(ctx context.Context, c *Command) (*CommandRequest, error) {
	if c.Type != CommandWindowsRaw || len(c.WindowsOps) == 0 || c.WindowsOps[0].Data != "secret=placeholder" {
		return nil, nil
	}
	h.calls++
	// Renderers run without the device lock: enqueueing for the same device
	// must not deadlock.
	if _, err := h.svc.Commands.Enqueue(ctx, c.DeviceID, CommandRequest{Type: CommandDeviceInformation}); err != nil {
		return nil, err
	}
	return &CommandRequest{WindowsOps: []WindowsOp{{Verb: VerbReplace, LocURI: "./x", Data: "secret=ticket:live" + c.ID}}}, nil
}

// Delivery-time secrets: NextForDevice / PendingForDevice hand the device
// the rendered command, the store, Get and List keep the placeholder; audit
// details never carry an install ticket.
func TestDeliveryRendering(t *testing.T) {
	e := newEnv(t)
	hook := &renderHook{}
	svc, err := NewServices(Deps{
		Store: e.store, Clock: e.clock, IDs: &seqIDs{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Platforms:       map[Platform]PlatformCommands{PlatformMacOS: e.mac, PlatformWindows: e.win},
		EnrollmentHooks: []EnrollmentHook{hook},
	})
	noErr(t, err)
	hook.svc = svc
	e.svc = svc
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("WINRENDER1", secret)
	for _, c := range must[[]Command](t)(svc.Commands.PendingForDevice(ctx, d.ID, 100)) {
		noErr(t, svc.Commands.ReportResult(ctx, CommandResult{CommandID: c.ID, DeviceID: d.ID, Status: CommandAcknowledged}))
	}
	c := must[*Command](t)(svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandWindowsRaw,
		WindowsOps: []WindowsOp{{Verb: VerbReplace, LocURI: "./x", Data: "secret=placeholder"}}}))

	got := must[[]Command](t)(svc.Commands.PendingForDevice(ctx, d.ID, 10))
	if len(got) != 1 || got[0].ID != c.ID || got[0].WindowsOps[0].Data != "secret=ticket:live"+c.ID || hook.calls != 1 {
		t.Fatalf("delivered = %+v", got)
	}
	stored := must[*Command](t)(svc.Commands.Get(ctx, c.ID))
	if stored.WindowsOps[0].Data != "secret=placeholder" || stored.Status != CommandSent {
		t.Fatalf("stored = %+v", stored)
	}
	// NextForDevice renders too.
	next := must[*Command](t)(svc.Commands.NextForDevice(ctx, d.ID, false))
	if next.ID == c.ID && next.WindowsOps[0].Data != "secret=ticket:live"+c.ID {
		t.Fatalf("next = %+v", next)
	}

	// Audit details are redacted (AuditService.Record and internal audits).
	noErr(t, svc.Audit.Record(ctx, AuditEvent{Action: "x.test", Details: map[string]string{"cmdline": `ENROLLMENTTOKEN="ticket:abcDEF_123-x"`}}))
	for _, ev := range e.store.audit {
		for _, v := range ev.Details {
			if strings.Contains(v, "abcDEF_123") {
				t.Fatalf("ticket in audit: %+v", ev)
			}
		}
	}
	if RedactInstallTickets(`a ticket:XYZ_1-2.3 b`) != "a ticket:REDACTED b" {
		t.Fatal(RedactInstallTickets(`a ticket:XYZ_1-2.3 b`))
	}
}
