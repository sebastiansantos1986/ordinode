package agentapi

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Install tickets
//
// An MDM-driven install has to hand the device a credential through the MDM
// command (the MSI command line on Windows, the managed-preferences profile
// on macOS). Ordinode stores every command payload and the admin API shows
// it to viewers, so a secret placed in a stored command could be read and
// raced by anyone with console read access.
//
// Deploy therefore stores the install commands with the placeholder
// core.AgentInstallSecretPlaceholder only. The real install TICKET
// ("ticket:" + 256-bit random) is created when core hands the command to
// the device (RenderCommandForDelivery, a core.CommandDeliveryRenderer):
// every delivery gets a fresh ticket, only its SHA-256 is stored
// (SettingInstallTickets), and the rendered payload exists only in the
// response to the device's authenticated MDM request. Knowing a ticket is
// therefore a proof that the caller received the command over that
// device's MDM channel (the device's MDM identity), not that it can read
// the console. The agent sends the ticket in AgentEnrollRequest.Token
// exactly like a token, and Enroll exchanges it server-side for a fresh,
// device-bound, single-use AgentEnrollmentToken whose secret never leaves
// the server:
//
//   - The ticket is only accepted after the device has ACKNOWLEDGED the
//     command through its MDM channel (before that: 409, the agent retries).
//   - It is single-use (all the tickets of one deployment together) and
//     expires with DeployAgentTokenTTL.
//   - A second presentation of a redeemed ticket means it leaked: the server
//     cannot tell which caller is genuine, so it burns the ticket, revokes
//     the token and PURGES the agent enrolled with it (certificate revoked,
//     the inventory snapshots it wrote deleted, the agent row deleted), and
//     audits "agent.enroll_failed" (reason install_ticket_replayed). An
//     admin then redeploys. Agents never write MDM device fields, so there
//     is nothing else to undo.
//   - The token it yields is bound to the device, so the agent links to that
//     device (links.go rule 1) and to no other.
//
// Not done: binding the agent's CSR key to a key the device attested. The
// MDM identity key lives in the device keychain / TPM, out of reach of the
// agent, and neither MDM protocol lets the server have the device attest an
// arbitrary agent key, so possession of the delivery-time ticket is the
// device proof.

// TicketPrefix starts every install ticket (':' never occurs in a
// core.RandomSecret, so tickets and tokens cannot be confused).
const TicketPrefix = "ticket:"

// SettingInstallTickets is the settings key of the install-ticket document.
const SettingInstallTickets = "agent.install_tickets"

// ticketTokenTTL is the lifetime of the token a ticket is exchanged for (it
// is consumed in the same request).
const ticketTokenTTL = 15 * time.Minute

// IsInstallTicket reports whether an enrollment secret is an install ticket.
func IsInstallTicket(secret string) bool { return strings.HasPrefix(secret, TicketPrefix) }

// maxTicketDeliveries bounds installTicket.Hashes (newest kept).
const maxTicketDeliveries = 8

type installTicket struct {
	ID string `json:"id"`
	// Hash is the ticket of a pre-delivery-rendering deployment (its secret
	// is in the stored command); "" for newer tickets.
	Hash string `json:"hash,omitempty"`
	// Hashes are the tickets rendered at delivery (one per delivery).
	Hashes []string `json:"hashes,omitempty"`
	// Install is what the commands are rebuilt with at delivery (without
	// the secret).
	Install       *core.AgentInstallRequest `json:"install,omitempty"`
	DeliveredAt   *time.Time                `json:"delivered_at,omitempty"`
	DeviceID      string                    `json:"device_id"`
	Platform      core.Platform             `json:"platform"`
	GateCommandID string                    `json:"gate_command_id"`
	CommandIDs    []string                  `json:"command_ids"`
	ExpiresAt     time.Time                 `json:"expires_at"`
	CreatedAt     time.Time                 `json:"created_at"`
	TokenID       string                    `json:"token_id,omitempty"`
	RedeemedAt    *time.Time                `json:"redeemed_at,omitempty"`
	AgentID       string                    `json:"agent_id,omitempty"`
	Burned        bool                      `json:"burned,omitempty"`
}

func (s *Service) loadTicketsLocked(ctx context.Context) ([]installTicket, error) {
	var ts []installTicket
	if _, err := s.getSetting(ctx, SettingInstallTickets, &ts); err != nil {
		return nil, err
	}
	return ts, nil
}

// saveTicketsLocked stores ts minus tickets expired for more than a day.
func (s *Service) saveTicketsLocked(ctx context.Context, ts []installTicket) error {
	cut := s.now().Add(-24 * time.Hour)
	keep := ts[:0]
	for _, t := range ts {
		if t.ExpiresAt.After(cut) {
			keep = append(keep, t)
		}
	}
	return s.putSetting(ctx, SettingInstallTickets, keep)
}

// ticketTokenLocked validates an install ticket and returns it with the
// device-bound token it is exchanged for. ErrConflict: not usable YET.
func (s *Service) ticketTokenLocked(ctx context.Context, secret string, platform core.Platform) (*installTicket, *core.AgentEnrollmentToken, error) {
	ts, err := s.loadTicketsLocked(ctx)
	if err != nil {
		return nil, nil, err
	}
	h := core.HashSecret(secret)
	idx := -1
	for i := range ts {
		if ts[i].matches(h) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, nil, core.ErrTokenInvalid
	}
	t := &ts[idx]
	now := s.now()
	switch {
	case t.Burned:
		return nil, nil, core.ErrTokenInvalid
	case t.RedeemedAt != nil:
		s.burnTicketLocked(ctx, t)
		if err := s.saveTicketsLocked(ctx, ts); err != nil {
			s.cfg.Log.Warn("agentapi: save burned ticket", "ticket", t.ID, "err", err)
		}
		return nil, nil, core.ErrTokenInvalid
	case !now.Before(t.ExpiresAt), t.Platform != platform:
		return nil, nil, core.ErrTokenInvalid
	}
	cmd, err := s.cfg.Commands.Get(ctx, t.GateCommandID)
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil, core.ErrTokenInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	switch cmd.Status {
	case core.CommandAcknowledged:
	case core.CommandError, core.CommandCanceled:
		return nil, nil, core.ErrTokenInvalid
	default:
		return nil, nil, errConflict("the device has not confirmed the agent installation yet; retry later")
	}
	if t.TokenID != "" {
		if tok, err := s.cfg.Store.GetAgentToken(ctx, t.TokenID); err == nil && tok.RevokedAt == nil && now.Before(tok.ExpiresAt) {
			return t, tok, nil
		}
	}
	exp := now.Add(ticketTokenTTL)
	if exp.After(t.ExpiresAt) {
		exp = t.ExpiresAt
	}
	tok := &core.AgentEnrollmentToken{
		ID:          s.cfg.IDs.NewID(),
		SecretHash:  core.HashSecret(core.RandomSecret()), // secret discarded: used server-side only
		Description: "MDM agent install (ticket " + t.ID + ")",
		Platform:    t.Platform,
		DeviceID:    t.DeviceID,
		MaxUses:     1,
		ExpiresAt:   exp,
		CreatedAt:   now,
	}
	if err := s.cfg.Store.CreateAgentToken(ctx, tok); err != nil {
		return nil, nil, err
	}
	t.TokenID = tok.ID
	if err := s.saveTicketsLocked(ctx, ts); err != nil {
		return nil, nil, err
	}
	s.audit(ctx, "agent_token.created", "agent_token", tok.ID, map[string]string{
		"device_id": t.DeviceID, "install_ticket_id": t.ID, "max_uses": "1"})
	cp := *t
	return &cp, tok, nil
}

// matches reports whether the ticket hash h belongs to t.
func (t *installTicket) matches(h string) bool {
	if t.Hash != "" && t.Hash == h {
		return true
	}
	for _, x := range t.Hashes {
		if x == h {
			return true
		}
	}
	return false
}

// burnTicketLocked handles a replayed ticket (see "Install tickets"): the
// agent enrolled with it is purged.
func (s *Service) burnTicketLocked(ctx context.Context, t *installTicket) {
	t.Burned = true
	now := s.now()
	if t.TokenID != "" {
		_ = s.cfg.Store.RevokeAgentToken(ctx, t.TokenID, now)
	}
	if t.AgentID != "" {
		if a, err := s.cfg.Store.GetAgent(ctx, t.AgentID); err == nil {
			if n, err := s.purgeAgentLocked(ctx, a); err != nil {
				s.cfg.Log.Warn("agentapi: purge agent of a replayed ticket", "agent", a.ID, "err", err)
			} else {
				s.audit(ctx, "agent.deleted", "agent", a.ID, map[string]string{"device_id": a.DeviceID,
					"reason": "install_ticket_replayed", "snapshots_deleted": strconv.Itoa(n)})
			}
		}
	}
	s.audit(ctx, "agent.enroll_failed", "device", t.DeviceID, map[string]string{
		"reason": "install_ticket_replayed", "install_ticket_id": t.ID, "agent_id": t.AgentID})
}

// purgeAgentLocked revokes a (and its certificate), deletes the inventory
// snapshots it wrote and its row, and the agent-only device left without
// agents. Returns the number of snapshots deleted.
func (s *Service) purgeAgentLocked(ctx context.Context, a *core.Agent) (int, error) {
	if err := s.revokeAgent(ctx, a); err != nil {
		return 0, err
	}
	n := 0
	if pr, ok := s.cfg.Store.(core.InventorySnapshotPruner); ok {
		snaps, err := s.cfg.Store.ListInventorySnapshots(ctx, a.DeviceID, core.Page{Limit: core.MaxPageLimit})
		if err != nil {
			return 0, err
		}
		var ids []string
		for _, sn := range snaps {
			if sn.Source == core.InventorySourceAgent && sn.Extra["agent_id"] == a.ID {
				ids = append(ids, sn.ID)
			}
		}
		if len(ids) > 0 {
			if err := pr.DeleteInventorySnapshots(ctx, a.DeviceID, ids); err != nil {
				return 0, err
			}
			n = len(ids)
		}
	} else {
		s.cfg.Log.Warn("agentapi: the store cannot delete inventory snapshots; the purged agent's inventory stays", "agent", a.ID)
	}
	if err := s.cfg.Store.DeleteAgent(ctx, a.ID); err != nil && !errors.Is(err, core.ErrNotFound) {
		return n, err
	}
	s.deleteOrphanPlaceholder(ctx, a.DeviceID)
	return n, nil
}

// scrubConfigProfile stops a Mac from keeping the install ticket in its
// managed preferences once the agent redeemed it: it queues the agent
// configuration profile again, without EnrollmentToken (same identifier,
// so it replaces the installed one). The command belongs to no ticket, so
// it is delivered as stored. Best effort (logged): the ticket is spent and
// burns on any reuse anyway.
func (s *Service) scrubConfigProfile(ctx context.Context, t *installTicket, deviceID string) {
	if t.Platform != core.PlatformMacOS || t.Install == nil {
		return
	}
	ai := *t.Install
	ai.EnrollmentSecret = ""
	c, err := s.cfg.Commands.Enqueue(ctx, deviceID, core.CommandRequest{Type: core.CommandInstallAgentConfig, AgentInstall: &ai})
	if err != nil {
		s.cfg.Log.Warn("agentapi: queue the agent configuration profile without the ticket", "device", deviceID, "err", err)
		return
	}
	s.audit(ctx, "agent.config_scrub_queued", "device", deviceID, map[string]string{"install_ticket_id": t.ID, "command_id": c.ID})
}

// RenderCommandForDelivery implements core.CommandDeliveryRenderer: the
// agent install command that carries the enrollment secret (macOS
// InstallAgentConfig, Windows InstallAgent) gets a fresh install ticket for
// this delivery. Commands of no live ticket are delivered as stored (with
// the placeholder, which never enrolls).
func (s *Service) RenderCommandForDelivery(ctx context.Context, c *core.Command) (*core.CommandRequest, error) {
	if c == nil {
		return nil, nil
	}
	switch {
	case c.Type == core.CommandInstallAgentConfig && c.Platform == core.PlatformMacOS:
	case c.Type == core.CommandInstallAgent && c.Platform == core.PlatformWindows:
	default:
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, err := s.loadTicketsLocked(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	for i := range ts {
		t := &ts[i]
		if t.DeviceID != c.DeviceID || !slices.Contains(t.CommandIDs, c.ID) {
			continue
		}
		if t.Install == nil || t.Burned || t.RedeemedAt != nil || !now.Before(t.ExpiresAt) {
			return nil, nil
		}
		secret := TicketPrefix + core.RandomSecret()
		t.Hashes = append(t.Hashes, core.HashSecret(secret))
		if len(t.Hashes) > maxTicketDeliveries {
			t.Hashes = append([]string(nil), t.Hashes[len(t.Hashes)-maxTicketDeliveries:]...)
		}
		t.DeliveredAt = &now
		if err := s.saveTicketsLocked(ctx, ts); err != nil {
			return nil, err
		}
		ai := *t.Install
		ai.EnrollmentSecret = secret
		return &core.CommandRequest{Type: c.Type, AgentInstall: &ai}, nil
	}
	return nil, nil
}

func (s *Service) markTicketRedeemedLocked(ctx context.Context, ticketID, agentID string) error {
	ts, err := s.loadTicketsLocked(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for i := range ts {
		if ts[i].ID == ticketID {
			ts[i].RedeemedAt = &now
			ts[i].AgentID = agentID
		}
	}
	return s.saveTicketsLocked(ctx, ts)
}

// --- core.AgentDeployer / core.EnrollmentHook ---

// DeploymentSettings implements core.AgentDeployer.
func (s *Service) DeploymentSettings(ctx context.Context) (*core.AgentDeploymentSettings, error) {
	var st core.AgentDeploymentSettings
	if _, err := s.getSetting(ctx, core.SettingAgentDeployment, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SetDeploymentSettings implements core.AgentDeployer. A package's
// Platform may be left empty (it is set from its slot); a package in the
// wrong slot is ErrInvalid.
func (s *Service) SetDeploymentSettings(ctx context.Context, in core.AgentDeploymentSettings) (*core.AgentDeploymentSettings, error) {
	out := core.AgentDeploymentSettings{AutoInstall: in.AutoInstall}
	for _, slot := range []struct {
		src      *core.AgentPackage
		dst      **core.AgentPackage
		platform core.Platform
	}{{in.MacOS, &out.MacOS, core.PlatformMacOS}, {in.Windows, &out.Windows, core.PlatformWindows}} {
		if slot.src == nil {
			continue
		}
		p := *slot.src
		if p.Platform == "" {
			p.Platform = slot.platform
		}
		if p.Platform != slot.platform {
			return nil, invalidf("the %s package has platform %q", slot.platform, p.Platform)
		}
		p.SHA256 = strings.ToLower(strings.TrimSpace(p.SHA256))
		if err := validatePackage(p); err != nil {
			return nil, err
		}
		*slot.dst = &p
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.putSetting(ctx, core.SettingAgentDeployment, out); err != nil {
		return nil, err
	}
	d := map[string]string{"auto_install": boolString(out.AutoInstall)}
	if out.MacOS != nil {
		d["macos_version"] = out.MacOS.Version
	}
	if out.Windows != nil {
		d["windows_version"] = out.Windows.Version
	}
	s.audit(ctx, "agent.deployment_updated", "settings", core.SettingAgentDeployment, d)
	return &out, nil
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// Deploy implements core.AgentDeployer (see "Install tickets").
func (s *Service) Deploy(ctx context.Context, deviceID string) ([]core.Command, error) {
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if d.Status != core.DeviceStatusEnrolled {
		return nil, errConflict("device %s is not enrolled in MDM (status %s)", d.ID, d.Status)
	}
	st, err := s.DeploymentSettings(ctx)
	if err != nil {
		return nil, err
	}
	var pkg *core.AgentPackage
	types := []core.CommandType{core.CommandInstallAgent}
	switch d.Platform {
	case core.PlatformMacOS:
		pkg = st.MacOS
		types = []core.CommandType{core.CommandInstallAgentConfig, core.CommandInstallAgent}
	case core.PlatformWindows:
		pkg = st.Windows
	}
	if pkg == nil {
		return nil, invalidf("no agent package is configured for %s", d.Platform)
	}
	if err := validatePackage(*pkg); err != nil {
		return nil, err
	}
	if err := validateServerURL(s.cfg.ServerURL); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	// The stored commands carry only the placeholder; the ticket is rendered
	// per delivery (RenderCommandForDelivery).
	ai := &core.AgentInstallRequest{Package: *pkg, ServerURL: strings.TrimRight(s.cfg.ServerURL, "/"),
		EnrollmentSecret: core.AgentInstallSecretPlaceholder}
	cmds := make([]core.Command, 0, len(types))
	for _, typ := range types {
		c, err := s.cfg.Commands.Enqueue(ctx, d.ID, core.CommandRequest{Type: typ, AgentInstall: ai})
		if err != nil {
			for _, prev := range cmds {
				_ = s.cfg.Commands.Cancel(context.WithoutCancel(ctx), prev.ID)
			}
			return nil, err
		}
		cmds = append(cmds, *c)
	}
	install := *ai
	install.EnrollmentSecret = ""
	t := installTicket{
		ID:            s.cfg.IDs.NewID(),
		Install:       &install,
		DeviceID:      d.ID,
		Platform:      d.Platform,
		GateCommandID: cmds[len(cmds)-1].ID,
		ExpiresAt:     now.Add(core.DeployAgentTokenTTL),
		CreatedAt:     now,
	}
	for _, c := range cmds {
		t.CommandIDs = append(t.CommandIDs, c.ID)
	}
	var superseded []string
	ts, err := s.loadTicketsLocked(ctx)
	if err == nil {
		// A redeploy supersedes the device's unredeemed tickets (their
		// commands still queued are canceled below).
		keep := ts[:0]
		for _, old := range ts {
			if old.DeviceID == d.ID && old.RedeemedAt == nil && !old.Burned {
				superseded = append(superseded, old.CommandIDs...)
				continue
			}
			keep = append(keep, old)
		}
		err = s.saveTicketsLocked(ctx, append(keep, t))
	}
	if err != nil {
		for _, c := range cmds {
			_ = s.cfg.Commands.Cancel(context.WithoutCancel(ctx), c.ID)
		}
		return nil, err
	}
	for _, id := range superseded {
		if c, err := s.cfg.Commands.Get(ctx, id); err == nil && !c.Status.Terminal() {
			_ = s.cfg.Commands.Cancel(ctx, id)
		}
	}
	ids := strings.Join(t.CommandIDs, ",")
	s.audit(ctx, "agent.deploy_queued", "device", d.ID, map[string]string{
		"install_ticket_id": t.ID, "commands": ids, "package_version": pkg.Version, "platform": string(d.Platform)})
	return cmds, nil
}

// DeviceEnrolled implements core.EnrollmentHook: Deploy when
// AgentDeploymentSettings.AutoInstall and a package for the platform exist
// (and the device has no active agent yet).
func (s *Service) DeviceEnrolled(ctx context.Context, d *core.Device) error {
	if d == nil {
		return nil
	}
	st, err := s.DeploymentSettings(ctx)
	if err != nil {
		return err
	}
	if !st.AutoInstall {
		return nil
	}
	if (d.Platform == core.PlatformMacOS && st.MacOS == nil) || (d.Platform == core.PlatformWindows && st.Windows == nil) {
		return nil
	}
	act, err := s.activeAgents(ctx, d.ID)
	if err != nil {
		return err
	}
	if len(act) > 0 {
		return nil
	}
	_, err = s.Deploy(ctx, d.ID)
	return err
}

// Package validation. agentapi may not import internal/agentinstall
// (allowed imports: core, pki, identity), so these mirror
// agentinstall.ValidatePackage; the command builders validate again.
var (
	pkgSHA256Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pkgProductRe  = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	pkgBundleIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]{0,154}$`)
	pkgTeamIDRe   = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	pkgVersionRe  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_\-]{0,63}$`)
)

func validateHTTPS(what, raw string) error {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\" \t\r\n\x00") {
		return invalidf("%s must be an https URL without spaces or quotes", what)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return invalidf("%s must be an absolute https URL", what)
	}
	return nil
}

func validateServerURL(raw string) error {
	if raw == "" {
		return invalidf("the server URL (server_url) is not configured")
	}
	return validateHTTPS("server URL", raw)
}

func validatePackage(p core.AgentPackage) error {
	if err := validateHTTPS("package url", p.URL); err != nil {
		return err
	}
	switch {
	case !pkgSHA256Re.MatchString(p.SHA256):
		return invalidf("sha256 must be 64 lowercase hex characters")
	case p.SizeBytes <= 0:
		return invalidf("size_bytes must be > 0")
	case !pkgVersionRe.MatchString(p.Version):
		return invalidf("version is empty or contains invalid characters")
	}
	switch p.Platform {
	case core.PlatformMacOS:
		if !pkgBundleIDRe.MatchString(p.BundleIdentifier) {
			return invalidf("macOS packages need a bundle_identifier")
		}
		if p.TeamID != "" && !pkgTeamIDRe.MatchString(p.TeamID) {
			return invalidf("team_id must be 10 upper-case letters or digits")
		}
	case core.PlatformWindows:
		if !pkgProductRe.MatchString(p.ProductCode) {
			return invalidf("product_code must be a GUID in braces")
		}
		if len(p.Publisher) > 200 {
			return invalidf("publisher is too long")
		}
	default:
		return invalidf("unknown platform %q", p.Platform)
	}
	return nil
}
