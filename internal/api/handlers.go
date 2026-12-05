package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// ---------------------------------------------------------------------------
// Meta

func (a *API) health(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// infoResponse extends Info with facts about the caller, so the UI can hide
// what the caller may not do.
type infoResponse struct {
	Info
	// Actor is the audit actor of the caller ("api:bootstrap",
	// "api:token:<id>" or "user:<id>").
	Actor string `json:"actor"`
	// AuthKind is "bootstrap", "api_token" or "session".
	AuthKind string    `json:"auth_kind"`
	Role     core.Role `json:"role"`
	// User is the signed-in console user (null for bearer tokens).
	User *core.User `json:"user"`
	// CanManageAPITokens / CanManageUsers are true for the bootstrap token
	// and admin users.
	CanManageAPITokens bool `json:"can_manage_api_tokens"`
	CanManageUsers     bool `json:"can_manage_users"`
}

func (a *API) info(w http.ResponseWriter, r *http.Request) {
	m := meFor(principalFrom(r))
	a.writeJSON(w, http.StatusOK, infoResponse{
		Info:               a.cfg.Info,
		Actor:              m.Actor,
		AuthKind:           m.Kind,
		Role:               m.Role,
		User:               m.User,
		CanManageAPITokens: m.CanManageAPITokens,
		CanManageUsers:     m.CanManageUsers,
	})
}

func (a *API) openAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPISpec)
}

// ---------------------------------------------------------------------------
// Devices

func (a *API) listDevices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	plat, err := parsePlatform(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	status := core.DeviceStatus(q.Get("status"))
	if status != "" && !status.Valid() {
		a.fail(w, r, invalidf("unknown device status %q", string(status)))
		return
	}
	search := q.Get("search")
	if search == "" {
		search = q.Get("q")
	}
	items, err := a.cfg.Services.Devices.List(r.Context(), core.DeviceFilter{
		Platform: plat, Status: status, Search: strings.TrimSpace(search), Page: page,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}

func (a *API) getDevice(w http.ResponseWriter, r *http.Request) {
	d, err := a.cfg.Services.Devices.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, d)
}

func (a *API) deleteDevice(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.Devices.Delete(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	a.invalidatePosture()
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) unenrollDevice(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.Devices.Unenroll(r.Context(), r.PathValue("id"), "admin"); err != nil {
		a.fail(w, r, err)
		return
	}
	a.invalidatePosture()
	w.WriteHeader(http.StatusNoContent)
}

// invalidatePosture marks the cached fleet snapshot out of date after a
// device is deleted or unenrolled and starts a background rebuild: Home
// and Posture stop showing the device when that rebuild ends (seconds),
// not after the 5-minute cache expiry.
func (a *API) invalidatePosture() {
	if p, ok := a.cfg.Services.Posture.(interface{ Invalidate() }); ok {
		p.Invalidate()
	}
}

// allowReenroll approves one re-enrollment of the device: the next
// enrollment that presents this device's identifier (within core's
// ReenrollWindow) may replace the device's current identity certificate.
// Without this approval core refuses an enrollment for an identifier that
// is still bound to an unrevoked certificate (so a leaked enrollment secret
// cannot take over an existing device). Core audits it
// ("device.reenroll_allowed"). 501 if Services.Devices does not implement
// core.ReenrollApprover.
func (a *API) allowReenroll(w http.ResponseWriter, r *http.Request) {
	if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
		a.fail(w, r, err)
		return
	}
	d, err := a.cfg.Services.AllowReenroll(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, d)
}

func (a *API) deviceInventory(w http.ResponseWriter, r *http.Request) {
	page, err := parsePage(r.URL.Query())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.Devices.Inventory(r.Context(), r.PathValue("id"), page)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}

func (a *API) deviceEnrollments(w http.ResponseWriter, r *http.Request) {
	items, err := a.cfg.Services.Devices.Enrollments(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(items))
}

func (a *API) deviceCommands(w http.ResponseWriter, r *http.Request) {
	a.commandList(w, r, r.PathValue("id"))
}

func (a *API) enqueueCommand(w http.ResponseWriter, r *http.Request) {
	var req core.CommandRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	if req.Type == "" {
		a.fail(w, r, invalidf("field \"type\" is required"))
		return
	}
	// Agent installation goes through AgentDeployer (device-bound token,
	// configured package), never through a raw command body.
	if req.AgentInstall != nil || req.Type == core.CommandInstallAgent || req.Type == core.CommandInstallAgentConfig {
		a.fail(w, r, invalidf("agent installation commands cannot be queued directly; use POST /devices/{id}/actions/install-agent"))
		return
	}
	cmd, err := a.cfg.Services.Commands.Enqueue(r.Context(), r.PathValue("id"), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, cmd)
}

func (a *API) deviceAssignments(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Make sure the device exists so unknown IDs answer 404, not [].
	if _, err := a.cfg.Services.Devices.Get(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.Profiles.ListAssignments(r.Context(), core.AssignmentFilter{DeviceID: id})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(items))
}

// actionBody is the optional body of POST /devices/{id}/actions/{action}.
type actionBody struct {
	PIN         string `json:"pin,omitempty"`
	Message     string `json:"message,omitempty"`
	PhoneNumber string `json:"phone_number,omitempty"`
}

// macOSInventoryCommands are queued by the refresh-inventory action on macOS.
var macOSInventoryCommands = []core.CommandType{
	core.CommandDeviceInformation,
	core.CommandSecurityInfo,
	core.CommandInstalledApplicationList,
	core.CommandProfileList,
}

// deviceAction is a convenience wrapper around Commands.Enqueue:
//
//	lock {pin,message,phone_number} -> DeviceLock
//	wipe {pin}                      -> EraseDevice
//	restart                         -> RestartDevice
//	refresh-inventory               -> inventory commands (list response)
func (a *API) deviceAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	var body actionBody
	var req core.CommandRequest
	switch action {
	case "lock":
		if err := decodeJSON(w, r, &body, true); err != nil {
			a.fail(w, r, err)
			return
		}
		req = core.CommandRequest{Type: core.CommandDeviceLock, PIN: body.PIN,
			Message: body.Message, PhoneNumber: body.PhoneNumber}
	case "wipe":
		if err := decodeJSON(w, r, &body, true); err != nil {
			a.fail(w, r, err)
			return
		}
		if body.Message != "" || body.PhoneNumber != "" {
			a.fail(w, r, invalidf("wipe accepts only \"pin\""))
			return
		}
		req = core.CommandRequest{Type: core.CommandEraseDevice, PIN: body.PIN}
	case "restart":
		if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
			a.fail(w, r, err)
			return
		}
		req = core.CommandRequest{Type: core.CommandRestartDevice}
	case "refresh-inventory":
		if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
			a.fail(w, r, err)
			return
		}
		a.refreshInventory(w, r, id)
		return
	default:
		a.writeError(w, r, http.StatusNotFound, "not_found", "unknown action")
		return
	}
	cmd, err := a.cfg.Services.Commands.Enqueue(r.Context(), id, req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, cmd)
}

func (a *API) refreshInventory(w http.ResponseWriter, r *http.Request, id string) {
	d, err := a.cfg.Services.Devices.Get(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	types := []core.CommandType{core.CommandDeviceInformation}
	if d.Platform == core.PlatformMacOS {
		types = macOSInventoryCommands
	}
	cmds := make([]core.Command, 0, len(types))
	for _, t := range types {
		cmd, err := a.cfg.Services.Commands.Enqueue(r.Context(), id, core.CommandRequest{Type: t})
		if err != nil {
			a.fail(w, r, err)
			return
		}
		cmds = append(cmds, *cmd)
	}
	a.writeJSON(w, http.StatusCreated, itemsResponse(cmds))
}

// ---------------------------------------------------------------------------
// Commands

func (a *API) listCommands(w http.ResponseWriter, r *http.Request) {
	a.commandList(w, r, r.URL.Query().Get("device_id"))
}

func (a *API) commandList(w http.ResponseWriter, r *http.Request, deviceID string) {
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	statuses, err := parseStatuses(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.Commands.List(r.Context(), core.CommandFilter{
		DeviceID: deviceID, Statuses: statuses, Type: core.CommandType(q.Get("type")), Page: page,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(redactCommands(items), page))
}

func (a *API) getCommand(w http.ResponseWriter, r *http.Request) {
	c, err := a.cfg.Services.Commands.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, redactCommand(*c))
}

// redactCommand removes agent enrollment secrets from a command shown by
// the API, for every caller. Stored agent install commands carry only
// core.AgentInstallSecretPlaceholder (the ticket is rendered at delivery),
// but commands queued by older versions hold a live ticket: the Windows
// MSI command line is redacted, the macOS agent configuration profile
// (the ticket is base64 inside the plist) is not shown at all.
func redactCommand(c core.Command) core.Command {
	switch c.Type {
	case core.CommandInstallAgentConfig:
		c.ApplePayload = nil
	case core.CommandInstallAgent:
		if len(c.WindowsOps) > 0 {
			ops := make([]core.WindowsOp, len(c.WindowsOps))
			for i, op := range c.WindowsOps {
				op.Data = core.RedactInstallTickets(op.Data)
				ops[i] = op
			}
			c.WindowsOps = ops
		}
	}
	return c
}

func redactCommands(items []core.Command) []core.Command {
	if items == nil {
		return nil
	}
	out := make([]core.Command, len(items))
	for i := range items {
		out[i] = redactCommand(items[i])
	}
	return out
}

func (a *API) cancelCommand(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.Commands.Cancel(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Profiles

func (a *API) listProfiles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	plat, err := parsePlatform(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.Profiles.List(r.Context(), core.ProfileFilter{Platform: plat, Page: page})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}

// profileInput reads a ProfileInput either from a JSON body or from a raw
// .mobileconfig upload (Content-Type application/x-apple-aspen-config or
// application/octet-stream) with ?name=&description= query parameters.
func (a *API) profileInput(w http.ResponseWriter, r *http.Request) (core.ProfileInput, error) {
	var in core.ProfileInput
	mt, err := mediaType(r)
	if err != nil {
		return in, err
	}
	switch mt {
	case contentTypeMobileConfig, "application/octet-stream":
		body, err := readBodyLimit(w, r, maxProfileBytes)
		if err != nil {
			if errors.Is(err, errTooLarge) {
				return in, errProfileTooLarge
			}
			return in, err
		}
		if len(body) == 0 {
			return in, invalidf("profile body is empty")
		}
		q := r.URL.Query()
		in = core.ProfileInput{
			Name:         q.Get("name"),
			Description:  q.Get("description"),
			Platform:     core.PlatformMacOS,
			MobileConfig: body,
		}
	default:
		if err := decodeJSONLimit(w, r, &in, false, maxProfileJSONBytes); err != nil {
			if errors.Is(err, errTooLarge) {
				return in, errProfileTooLarge
			}
			return in, err
		}
	}
	if profilePayloadSize(in) > maxProfileBytes {
		return in, errProfileTooLarge
	}
	return in, nil
}

// profilePayloadSize is the size of the content delivered to devices: the
// decoded .mobileconfig, or the sum of the Windows items' LocURIs and data.
func profilePayloadSize(in core.ProfileInput) int {
	n := len(in.MobileConfig)
	for _, it := range in.WindowsItems {
		n += len(it.LocURI) + len(it.Data)
	}
	return n
}

func validateProfileInput(in core.ProfileInput, create bool) error {
	if strings.TrimSpace(in.Name) == "" {
		return invalidf("field \"name\" is required")
	}
	if !create {
		return nil
	}
	switch in.Platform {
	case core.PlatformMacOS:
		if len(in.MobileConfig) == 0 {
			return invalidf("macOS profiles require \"mobileconfig\" (base64)")
		}
		if len(in.WindowsItems) > 0 {
			return invalidf("macOS profiles cannot have \"windows_items\"")
		}
	case core.PlatformWindows:
		if len(in.WindowsItems) == 0 {
			return invalidf("Windows profiles require \"windows_items\"")
		}
		if len(in.MobileConfig) > 0 {
			return invalidf("Windows profiles cannot have \"mobileconfig\"")
		}
	case "":
		return invalidf("field \"platform\" is required")
	default:
		return invalidf("unknown platform %q", string(in.Platform))
	}
	return nil
}

func (a *API) createProfile(w http.ResponseWriter, r *http.Request) {
	in, err := a.profileInput(w, r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := validateProfileInput(in, true); err != nil {
		a.fail(w, r, err)
		return
	}
	p, err := a.cfg.Services.Profiles.Create(r.Context(), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, p)
}

func (a *API) getProfile(w http.ResponseWriter, r *http.Request) {
	p, err := a.cfg.Services.Profiles.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, p)
}

func (a *API) updateProfile(w http.ResponseWriter, r *http.Request) {
	in, err := a.profileInput(w, r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := validateProfileInput(in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	p, err := a.cfg.Services.Profiles.Update(r.Context(), r.PathValue("id"), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, p)
}

func (a *API) deleteProfile(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.Profiles.Delete(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) profileAssignments(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.cfg.Services.Profiles.Get(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.Profiles.ListAssignments(r.Context(), core.AssignmentFilter{ProfileID: id})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(items))
}

func (a *API) assign(w http.ResponseWriter, r *http.Request) {
	as, err := a.cfg.Services.Profiles.Assign(r.Context(), r.PathValue("id"), r.PathValue("device_id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, as)
}

func (a *API) unassign(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.Profiles.Unassign(r.Context(), r.PathValue("id"), r.PathValue("device_id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Enrollment tokens

// enrollmentTokenCreatedResponse extends EnrollmentTokenCreated with the
// Windows discovery details a user needs for manual enrollment (Settings ›
// Accounts › Access work or school › "Enroll only in device management").
type enrollmentTokenCreatedResponse struct {
	EnrollmentTokenCreated
	WindowsDiscoveryURL string `json:"windows_discovery_url,omitempty"`
	WindowsUsername     string `json:"windows_username,omitempty"`
}

func (a *API) listEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	page, err := parsePage(r.URL.Query())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.Enrollments.ListTokens(r.Context(), page)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}

func (a *API) createEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	var req core.CreateEnrollmentTokenRequest
	if err := decodeJSON(w, r, &req, true); err != nil {
		a.fail(w, r, err)
		return
	}
	if req.Platform != "" && !req.Platform.Valid() {
		a.fail(w, r, invalidf("unknown platform %q", string(req.Platform)))
		return
	}
	if req.MaxUses < 0 {
		a.fail(w, r, invalidf("\"max_uses\" must be >= 0"))
		return
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		a.fail(w, r, invalidf("\"expires_at\" must be in the future"))
		return
	}
	tok, secret, err := a.cfg.Services.Enrollments.CreateToken(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	resp := enrollmentTokenCreatedResponse{EnrollmentTokenCreated: EnrollmentTokenCreated{Token: *tok, Secret: secret}}
	if tok.Platform == "" || tok.Platform == core.PlatformMacOS {
		resp.AppleEnrollURL = core.AppleEnrollURL(a.cfg.ServerURL, secret)
	}
	if tok.Platform == "" || tok.Platform == core.PlatformWindows {
		resp.WindowsEnrollURL = core.WindowsEnrollURL(a.cfg.ServerURL)
		resp.WindowsDiscoveryURL = core.JoinURL(a.cfg.ServerURL, core.PathWindowsDiscovery)
		resp.WindowsUsername = "enroll@" + serverHost(a.cfg.ServerURL)
	}
	a.writeJSON(w, http.StatusCreated, resp)
}

func (a *API) getEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	t, err := a.cfg.Services.Enrollments.GetToken(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, t)
}

func (a *API) revokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.Enrollments.RevokeToken(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// API tokens

// API token lifetimes: tokens created without "expires_at" expire after
// apiTokenDefaultTTL; no token may live longer than apiTokenMaxTTL.
const (
	apiTokenDefaultTTL = 90 * 24 * time.Hour
	apiTokenMaxTTL     = 365 * 24 * time.Hour
	// apiTokenTTLSlack tolerates client clock skew for "now + 365 days".
	apiTokenTTLSlack = time.Hour
)

type createAPITokenRequest struct {
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at"`
	ReadOnly  bool       `json:"read_only"`
}

func (a *API) listAPITokens(w http.ResponseWriter, r *http.Request) {
	page, err := parsePage(r.URL.Query())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.cfg.Services.APITokens.List(r.Context(), page)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}

func (a *API) createAPIToken(w http.ResponseWriter, r *http.Request) {
	var req createAPITokenRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		a.fail(w, r, invalidf("field \"name\" is required"))
		return
	}
	if len(req.Name) > 200 {
		a.fail(w, r, invalidf("field \"name\" is too long"))
		return
	}
	for _, reserved := range reservedTokenNames {
		if strings.EqualFold(req.Name, reserved) {
			a.fail(w, r, invalidf("the name %q is reserved", reserved))
			return
		}
	}
	now := time.Now()
	if req.ExpiresAt == nil {
		exp := now.Add(apiTokenDefaultTTL).UTC().Truncate(time.Second)
		req.ExpiresAt = &exp
	}
	if !req.ExpiresAt.After(now) {
		a.fail(w, r, invalidf("\"expires_at\" must be in the future"))
		return
	}
	if req.ExpiresAt.After(now.Add(apiTokenMaxTTL + apiTokenTTLSlack)) {
		a.fail(w, r, invalidf("\"expires_at\" must be at most 365 days in the future"))
		return
	}
	create := a.cfg.Services.APITokens.Create
	if req.ReadOnly {
		create = a.cfg.Services.APITokens.CreateReadOnly
	}
	tok, secret, err := create(r.Context(), req.Name, req.ExpiresAt)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, APITokenCreated{Token: *tok, Secret: secret})
}

func (a *API) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Services.APITokens.Revoke(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Audit

func (a *API) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	f := core.AuditFilter{
		TargetType: q.Get("target_type"),
		TargetID:   q.Get("target_id"),
		Actor:      q.Get("actor"),
		Action:     q.Get("action"),
		Page:       page,
	}
	if s := q.Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			a.fail(w, r, invalidf("query parameter \"since\" must be RFC 3339"))
			return
		}
		t = t.UTC()
		f.Since = &t
	}
	items, err := a.cfg.Services.Audit.List(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}
