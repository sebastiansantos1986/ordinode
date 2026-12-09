package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Third-party app patching through the Ordinode Agent (core.AppPatchService,
// internal/apppatch). Creating jobs, cancelling them and the settings
// (Jamf / Intune consent) are admin-only: they change computers.

func (a *API) registerAppPatchRoutes() {
	p := core.PathAPIPrefix + "patching/"
	get, post, put := http.MethodGet, http.MethodPost, http.MethodPut
	a.handle(p+"apps", route{get: a.patchApps})
	a.handle(p+"jobs", route{get: a.listPatchJobs, post: a.adminOnly(a.createPatchJobs)})
	a.handle(p+"jobs/preview", route{post: a.adminOnly(a.previewPatchJobs)})
	a.handle(p+"jobs/{id}", route{get: a.getPatchJob})
	a.handle(p+"jobs/{id}/cancel", route{post: a.adminOnly(a.cancelPatchJob)})
	a.handle(p+"settings", route{get: a.adminOnly(a.patchSettings), put: a.adminOnly(a.savePatchSettings)})
}

func (a *API) appPatch(w http.ResponseWriter, r *http.Request) core.AppPatchService {
	s := a.cfg.Services.AppPatch
	if !a.available(w, r, s) {
		return nil
	}
	return s
}

func (a *API) patchApps(w http.ResponseWriter, r *http.Request) {
	s := a.appPatch(w, r)
	if s == nil {
		return
	}
	latest := r.URL.Query().Get("latest")
	items, err := s.Catalog(r.Context(), latest == "1" || latest == "true")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if items == nil {
		items = []core.PatchCatalogApp{}
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) listPatchJobs(w http.ResponseWriter, r *http.Request) {
	s := a.appPatch(w, r)
	if s == nil {
		return
	}
	q := r.URL.Query()
	f := core.PatchJobFilter{AppID: strings.TrimSpace(q.Get("app_id")), DeviceID: strings.TrimSpace(q.Get("device_id"))}
	if st := strings.TrimSpace(q.Get("status")); st != "" {
		if st == "open" {
			f.Statuses = core.PatchJobOpen
		} else {
			f.Statuses = strings.Split(st, ",")
		}
	}
	for k, dst := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		if v := q.Get(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				a.fail(w, r, invalidf("%s must be a non-negative integer", k))
				return
			}
			*dst = n
		}
	}
	js, err := s.ListJobs(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if js == nil {
		js = []core.PatchJob{}
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": js})
}

func (a *API) patchJobsRequest(w http.ResponseWriter, r *http.Request) (core.AppPatchService, *core.CreatePatchJobsRequest) {
	s := a.appPatch(w, r)
	if s == nil {
		return nil, nil
	}
	var req core.CreatePatchJobsRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return nil, nil
	}
	return s, &req
}

func (a *API) createPatchJobs(w http.ResponseWriter, r *http.Request) {
	s, req := a.patchJobsRequest(w, r)
	if req == nil {
		return
	}
	res, err := s.CreateJobs(r.Context(), *req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, res)
}

func (a *API) previewPatchJobs(w http.ResponseWriter, r *http.Request) {
	s, req := a.patchJobsRequest(w, r)
	if req == nil {
		return
	}
	res, err := s.PreviewJobs(r.Context(), *req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

func (a *API) getPatchJob(w http.ResponseWriter, r *http.Request) {
	s := a.appPatch(w, r)
	if s == nil {
		return
	}
	j, err := s.GetJob(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, j)
}

func (a *API) cancelPatchJob(w http.ResponseWriter, r *http.Request) {
	s := a.appPatch(w, r)
	if s == nil {
		return
	}
	j, err := s.CancelJob(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, j)
}

func (a *API) patchSettings(w http.ResponseWriter, r *http.Request) {
	s := a.appPatch(w, r)
	if s == nil {
		return
	}
	v, err := s.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, v)
}

func (a *API) savePatchSettings(w http.ResponseWriter, r *http.Request) {
	s := a.appPatch(w, r)
	if s == nil {
		return
	}
	var in core.PatchSettings
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	v, err := s.SaveSettings(r.Context(), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, v)
}
