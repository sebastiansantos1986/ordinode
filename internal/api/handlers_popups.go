package api

import (
	"net/http"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Computer groups and end-user popup rules (core.PopupService).

func (a *API) registerPopupRoutes() {
	p := core.PathAPIPrefix
	get, post, put, del := http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete
	a.handle(p+"groups", route{get: a.listGroups, post: a.createGroup})
	a.handle(p+"groups/{id}", route{get: a.getGroup, put: a.updateGroup, del: a.deleteGroup})
	a.handle(p+"groups/{id}/members", route{get: a.groupMembers})
	a.handle(p+"popup-rules", route{get: a.listPopupRules, post: a.createPopupRule})
	a.handle(p+"popup-rules/preview", route{post: a.previewPopupRule})
	a.handle(p+"popup-rules/send", route{post: a.adminOnly(a.sendPopupRule)})
	a.handle(p+"popup-rules/{id}", route{put: a.updatePopupRule, del: a.deletePopupRule})
	a.handle(p+"popup-icons", route{get: a.listPopupIcons, post: a.addPopupIcon})
	a.handle(p+"popup-icons/{id}", route{del: a.deletePopupIcon})
}

func (a *API) popups(w http.ResponseWriter, r *http.Request) core.PopupService {
	s := a.cfg.Services.Popups
	if !a.available(w, r, s) {
		return nil
	}
	return s
}

func (a *API) listGroups(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	gs, err := s.ListGroups(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": gs})
}

func (a *API) getGroup(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	g, err := s.GetGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, g)
}

func (a *API) saveGroup(w http.ResponseWriter, r *http.Request, id string, status int) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	var g core.ComputerGroup
	if err := decodeJSON(w, r, &g, false); err != nil {
		a.fail(w, r, err)
		return
	}
	g.ID = id
	out, err := s.SaveGroup(r.Context(), g)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, status, out)
}

func (a *API) createGroup(w http.ResponseWriter, r *http.Request) {
	a.saveGroup(w, r, "", http.StatusCreated)
}

func (a *API) updateGroup(w http.ResponseWriter, r *http.Request) {
	a.saveGroup(w, r, r.PathValue("id"), http.StatusOK)
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	if err := s.DeleteGroup(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) groupMembers(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	ms, err := s.GroupMembers(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": ms})
}

func (a *API) listPopupRules(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	rs, err := s.ListRules(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": rs, "checks": core.PopupChecks})
}

func (a *API) savePopupRule(w http.ResponseWriter, r *http.Request, id string, status int) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	var in core.PopupRule
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	in.ID = id
	out, err := s.SaveRule(r.Context(), in)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, status, out)
}

func (a *API) createPopupRule(w http.ResponseWriter, r *http.Request) {
	a.savePopupRule(w, r, "", http.StatusCreated)
}

func (a *API) updatePopupRule(w http.ResponseWriter, r *http.Request) {
	a.savePopupRule(w, r, r.PathValue("id"), http.StatusOK)
}

func (a *API) deletePopupRule(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	if err := s.DeleteRule(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) previewPopupRule(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	var in core.PopupRule
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.Preview(r.Context(), in)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) sendPopupRule(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	var in core.PopupRule
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.SendNow(r.Context(), in)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) listPopupIcons(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	is, err := s.ListIcons(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": is})
}

// maxIconBody leaves room for base64 (4/3) and JSON around the image.
const maxIconBody = core.MaxPopupIconBytes*4/3 + 4096

func (a *API) addPopupIcon(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	var in core.AddPopupIconRequest
	if err := decodeJSONLimit(w, r, &in, false, maxIconBody); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.AddIcon(r.Context(), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, out)
}

func (a *API) deletePopupIcon(w http.ResponseWriter, r *http.Request) {
	s := a.popups(w, r)
	if s == nil {
		return
	}
	if err := s.DeleteIcon(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
