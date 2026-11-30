package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// maxAuthBodyBytes bounds sign-in and password bodies.
const maxAuthBodyBytes = 16 << 10

// UserResponse wraps a user ({"user": ...}).
type UserResponse struct {
	User *core.User `json:"user"`
}

// MeResponse describes the caller (GET /auth/me).
type MeResponse struct {
	// Kind is "session" (console user), "bootstrap" or "api_token".
	Kind  string    `json:"kind"`
	Actor string    `json:"actor"`
	Role  core.Role `json:"role"`
	// User is the signed-in console user (null for bearer tokens).
	User             *core.User `json:"user"`
	SessionExpiresAt *time.Time `json:"session_expires_at,omitempty"`
	// CanManageAPITokens / CanManageUsers: bootstrap token or admin user.
	CanManageAPITokens bool `json:"can_manage_api_tokens"`
	CanManageUsers     bool `json:"can_manage_users"`
}

func meFor(p *principal) MeResponse {
	m := MeResponse{Kind: p.kind, Actor: p.actor, Role: p.role(),
		CanManageAPITokens: p.isAdminUserOrBootstrap(), CanManageUsers: p.isAdminUserOrBootstrap()}
	if p.kind == kindSession {
		m.User = p.user
		if p.session != nil {
			exp := p.session.ExpiresAt
			m.SessionExpiresAt = &exp
		}
	}
	return m
}

func (a *API) requireUsers(w http.ResponseWriter, r *http.Request) bool {
	if a.users() == nil {
		a.fail(w, r, core.ErrNotImplemented)
		return false
	}
	return true
}

// tooMany answers 429 with Retry-After.
func (a *API) tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration, msg string) {
	retryAfter(w, wait)
	a.writeError(w, r, http.StatusTooManyRequests, "too_many_requests", msg)
}

// ---------------------------------------------------------------------------
// Sign-in

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	// Login CSRF: a browser request from another site carries its Origin.
	if err := a.checkOrigin(r, false); err != nil {
		a.writeError(w, r, http.StatusForbidden, "forbidden", err.Error())
		return
	}
	ip := core.ClientIPFromContext(r.Context())
	if ok, wait := a.loginLimiter.allow(ip); !ok {
		a.tooMany(w, r, wait, "too many sign-in attempts; try again later")
		return
	}
	var req loginRequest
	if err := decodeJSONLimit(w, r, &req, false, maxAuthBodyBytes); err != nil {
		a.fail(w, r, err)
		return
	}
	u, err := a.users().Authenticate(r.Context(), req.Username, req.Password)
	if err != nil {
		var le *core.LockedError
		switch {
		case errors.As(err, &le):
			a.tooMany(w, r, time.Until(le.Until), "too many sign-in attempts; try again later")
		case errors.Is(err, core.ErrUnauthorized), errors.Is(err, core.ErrInvalid), errors.Is(err, core.ErrNotFound):
			a.writeError(w, r, http.StatusUnauthorized, "unauthorized", genericLoginFailure)
		default:
			a.fail(w, r, err)
		}
		return
	}
	sess, token, err := a.users().CreateSession(r.Context(), u.ID, ip, r.UserAgent())
	if err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrNotFound) {
			a.writeError(w, r, http.StatusUnauthorized, "unauthorized", genericLoginFailure)
			return
		}
		a.fail(w, r, err)
		return
	}
	setSessionCookie(w, token, sess.ExpiresAt)
	a.writeJSON(w, http.StatusOK, UserResponse{User: u})
}

// logout ends the cookie's session (if any) and clears the cookie. Without
// a session cookie (e.g. bearer tokens) it only answers 204.
func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if err := a.checkCSRF(r); err != nil {
			a.writeError(w, r, http.StatusForbidden, "forbidden", err.Error())
			return
		}
		if a.users() != nil {
			if err := a.users().RevokeSession(r.Context(), c.Value); err != nil && !errors.Is(err, core.ErrNotFound) {
				a.log.Error("api: sign-out failed", "err", err)
			}
		}
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	a.writeJSON(w, http.StatusOK, meFor(principalFrom(r)))
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// changeOwnPassword changes the signed-in user's password. Every session of
// the user is revoked; this browser gets a new session cookie.
func (a *API) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil || p.kind != kindSession {
		a.writeError(w, r, http.StatusForbidden, "forbidden",
			"only signed-in console users can change their password (bearer tokens have none)")
		return
	}
	var req changePasswordRequest
	if err := decodeJSONLimit(w, r, &req, false, maxAuthBodyBytes); err != nil {
		a.fail(w, r, err)
		return
	}
	err := a.users().ChangePassword(r.Context(), p.user.ID, req.CurrentPassword, req.NewPassword)
	if err != nil {
		var le *core.LockedError
		if errors.As(err, &le) {
			a.tooMany(w, r, time.Until(le.Until), "too many failed attempts; try again later")
			return
		}
		if errors.Is(err, core.ErrUnauthorized) {
			// Disabled meanwhile: the session is gone too.
			clearSessionCookie(w)
		}
		a.fail(w, r, err)
		return
	}
	sess, token, err := a.users().CreateSession(r.Context(), p.user.ID, core.ClientIPFromContext(r.Context()), r.UserAgent())
	if err != nil {
		clearSessionCookie(w)
		a.fail(w, r, err)
		return
	}
	setSessionCookie(w, token, sess.ExpiresAt)
	u, err := a.users().Get(r.Context(), p.user.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, UserResponse{User: u})
}

// ---------------------------------------------------------------------------
// First-admin setup

func (a *API) setupStatus(w http.ResponseWriter, r *http.Request) {
	needs := false
	if a.users() != nil {
		n, err := a.users().Count(r.Context())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		needs = n == 0
	}
	a.writeJSON(w, http.StatusOK, map[string]bool{"needs_setup": needs})
}

type setupRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

// setup creates the first admin account. It needs the bootstrap token and
// works only while no user exists (409 afterwards).
func (a *API) setup(w http.ResponseWriter, r *http.Request) {
	if !isBootstrap(r) {
		a.writeError(w, r, http.StatusForbidden, "forbidden",
			"the first admin account is created with the bootstrap admin token (MDM_ADMIN_TOKEN)")
		return
	}
	if !a.requireUsers(w, r) {
		return
	}
	var req setupRequest
	if err := decodeJSONLimit(w, r, &req, false, maxAuthBodyBytes); err != nil {
		a.fail(w, r, err)
		return
	}
	u, err := a.users().CreateFirstAdmin(r.Context(), core.CreateUserInput{
		Username: req.Username, DisplayName: req.DisplayName, Password: req.Password, Role: core.RoleAdmin,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, UserResponse{User: u})
}

// ---------------------------------------------------------------------------
// Console users (admin only)

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	page, err := parsePage(r.URL.Query())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items, err := a.users().List(r.Context(), page)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(items, page))
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	var req core.CreateUserInput
	if err := decodeJSONLimit(w, r, &req, false, maxAuthBodyBytes); err != nil {
		a.fail(w, r, err)
		return
	}
	if req.Role == "" {
		req.Role = core.RoleViewer
	}
	u, err := a.users().Create(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, u)
}

func (a *API) getUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	u, err := a.users().Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, u)
}

func (a *API) patchUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	var req core.UpdateUserInput
	if err := decodeJSONLimit(w, r, &req, false, maxAuthBodyBytes); err != nil {
		a.fail(w, r, err)
		return
	}
	u, err := a.users().Update(r.Context(), r.PathValue("id"), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, u)
}

type resetPasswordRequest struct {
	Password string `json:"password"`
}

func (a *API) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	var req resetPasswordRequest
	if err := decodeJSONLimit(w, r, &req, false, maxAuthBodyBytes); err != nil {
		a.fail(w, r, err)
		return
	}
	if err := a.users().SetPassword(r.Context(), r.PathValue("id"), req.Password); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireUsers(w, r) {
		return
	}
	if err := a.users().Delete(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
