package core

import "context"

// PlatformCommands is implemented once per platform and injected into the
// service layer (core cannot import the protocol packages):
//
//	macOS:   internal/apple/commands.NewPlatform()
//	Windows: internal/windows/omadm.NewPlatform()
//
// Implementations must be safe for concurrent use and must not perform I/O.
type PlatformCommands interface {
	// Platform returns the platform handled.
	Platform() Platform

	// SupportedCommands lists the CommandTypes BuildCommand accepts.
	SupportedCommands() []CommandType

	// BuildCommand fills cmd.ApplePayload (macOS) or cmd.WindowsOps (Windows)
	// for req. On entry cmd.ID, cmd.DeviceID, cmd.Platform and cmd.Type
	// (== req.Type) are set. profile is non-nil iff req.ProfileID != "" (the
	// service loads it and checks profile.Platform == cmd.Platform).
	// Returns an error wrapping ErrInvalid for an unsupported type or bad
	// arguments (e.g. non-numeric PIN, missing profile).
	BuildCommand(cmd *Command, req CommandRequest, profile *Profile) error

	// ParseResult extracts inventory from an acknowledged command whose
	// Result (macOS) or WindowsResults (Windows) is populated. Returns
	// (nil, nil) for command types that carry no inventory. The service fills
	// ID, DeviceID, CommandID, Source and CollectedAt of the returned snapshot.
	ParseResult(cmd *Command) (*InventorySnapshot, error)

	// ValidateProfile checks a profile of this platform before it is stored
	// and normalizes it. macOS: MobileConfig must be an XML plist (optionally
	// CMS-signed) with PayloadType "Configuration"; sets p.Identifier from
	// its PayloadIdentifier. Windows: WindowsItems must be non-empty, each
	// with a LocURI starting "./", a known Format, Verb "" (-> VerbReplace),
	// VerbReplace or VerbAdd. Errors wrap ErrInvalid.
	ValidateProfile(p *Profile) error
}

// Notifier wakes a device so it contacts the server (APNs on macOS). The
// service calls it after enqueueing commands. Implementations return nil
// without doing anything when the device cannot be notified (e.g. no push
// token yet). Windows has no Notifier in the MVP (devices poll on the
// DMClient schedule).
//
// macOS implementation: internal/apple/apns.NewNotifier(pusher).
type Notifier interface {
	Notify(ctx context.Context, d *Device) error
}
