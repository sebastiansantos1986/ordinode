package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// Prefix is where the API mounts Handler (below /api/v1/).
const Prefix = "/api/v1/setup/"

const maxBody = 1 << 20

// Handler serves the TEMPORARY Setup API below Prefix. Authentication and
// the viewer rule (GET only) are the API's own (internal/api mounts this
// after its authentication); this handler trusts that.
//
//	GET    setup/workflows               {items: WorkflowSummary[]}
//	POST   setup/workflows               Workflow -> Workflow (201)
//	GET    setup/workflows/{id}          Workflow (+ checks)
//	PUT    setup/workflows/{id}          Workflow -> Workflow
//	DELETE setup/workflows/{id}          204
//	POST   setup/workflows/{id}/publish  {"target":"pilot"|"live"} -> Workflow (409 with checks when an error blocks it)
//	GET    setup/sources                 {items: LibrarySource[], sample: true}
//	GET    setup/devices                 {items: DeviceProgress[], sample: true}
//	GET    setup/settings, PUT setup/settings  Settings
func (s *Store) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.Trim(strings.TrimPrefix(r.URL.Path, Prefix), "/")
		parts := strings.Split(rest, "/")
		m := r.Method
		if m == http.MethodHead {
			m = http.MethodGet
		}
		switch {
		case rest == "workflows":
			switch m {
			case http.MethodGet:
				s.list(w)
			case http.MethodPost:
				var in Workflow
				if !decode(w, r, &in) {
					return
				}
				in.ID = ""
				s.reply(w, http.StatusCreated, func() (any, error) { return s.Save(r.Context(), in) })
			default:
				methodNotAllowed(w, "GET, POST")
			}
		case len(parts) == 2 && parts[0] == "workflows":
			id := parts[1]
			switch m {
			case http.MethodGet:
				wf, err := s.Get(id)
				if err != nil {
					writeErr(w, err)
					return
				}
				writeJSON(w, http.StatusOK, withChecks{wf, Check(wf, s.Settings())})
			case http.MethodPut:
				var in Workflow
				if !decode(w, r, &in) {
					return
				}
				in.ID = id
				s.reply(w, http.StatusOK, func() (any, error) {
					wf, err := s.Save(r.Context(), in)
					if err != nil {
						return nil, err
					}
					return withChecks{wf, Check(wf, s.Settings())}, nil
				})
			case http.MethodDelete:
				if err := s.Delete(r.Context(), id); err != nil {
					writeErr(w, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				methodNotAllowed(w, "DELETE, GET, PUT")
			}
		case len(parts) == 3 && parts[0] == "workflows" && parts[2] == "publish":
			if m != http.MethodPost {
				methodNotAllowed(w, "POST")
				return
			}
			var in struct {
				Target string `json:"target"`
			}
			if !decode(w, r, &in) {
				return
			}
			wf, fs, err := s.Publish(r.Context(), parts[1], in.Target)
			if errors.Is(err, ErrConflict) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "conflict", "message": "Fix the checks marked as errors before publishing: " + strings.TrimPrefix(err.Error(), "conflict: ")}, "checks": fs})
				return
			}
			if err != nil {
				writeErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, withChecks{wf, fs})
		case rest == "sources" && m == http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{"items": SampleSources(), "sample": true})
		case rest == "devices" && m == http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{"items": SampleDevices(s.List(), time.Now()), "sample": true})
		case rest == "settings":
			switch m {
			case http.MethodGet:
				writeJSON(w, http.StatusOK, s.Settings())
			case http.MethodPut:
				var in Settings
				if !decode(w, r, &in) {
					return
				}
				s.reply(w, http.StatusOK, func() (any, error) { return s.SaveSettings(r.Context(), in) })
			default:
				methodNotAllowed(w, "GET, PUT")
			}
		case rest == "sources" || rest == "devices":
			methodNotAllowed(w, "GET")
		default:
			writeJSON(w, http.StatusNotFound, errBody("not_found", "no such endpoint"))
		}
	})
}

// withChecks is a workflow plus its Checks list.
type withChecks struct {
	*Workflow
	Checks []Finding `json:"checks"`
}

// WorkflowSummary is one row of the Workflows list.
type WorkflowSummary struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	Platforms         []string    `json:"platforms"`
	Scope             []Condition `json:"scope"`
	Status            string      `json:"status"`
	Version           int         `json:"version"`
	Steps             int         `json:"steps"`
	EssentialsMin     int         `json:"essentials_min"` // longest of the platforms
	UpdatedAt         time.Time   `json:"updated_at"`
	UpdatedBy         string      `json:"updated_by,omitempty"`
	DevicesInProgress int         `json:"devices_in_progress"`
	Sample            bool        `json:"sample,omitempty"`
}

func (s *Store) list(w http.ResponseWriter) {
	wfs := s.List()
	busy := map[string]int{}
	for _, d := range SampleDevices(wfs, time.Now()) {
		if d.Status != "done" {
			busy[d.WorkflowID]++
		}
	}
	items := make([]WorkflowSummary, 0, len(wfs))
	for _, wf := range wfs {
		sum := WorkflowSummary{ID: wf.ID, Name: wf.Name, Platforms: []string{}, Scope: wf.Scope, Status: wf.Status, Version: wf.Version,
			UpdatedAt: wf.UpdatedAt, UpdatedBy: wf.UpdatedBy, DevicesInProgress: busy[wf.ID], Sample: wf.Sample}
		for _, pp := range []struct {
			name string
			p    *Plan
		}{{"macos", wf.MacOS}, {"windows", wf.Windows}} {
			if pp.p == nil {
				continue
			}
			sum.Platforms = append(sum.Platforms, pp.name)
			sum.Steps += len(pp.p.Essentials) + len(pp.p.Background)
			ess := 0
			for _, st := range pp.p.Essentials {
				ess += st.EstMin
			}
			if ess > sum.EssentialsMin {
				sum.EssentialsMin = ess
			}
		}
		items = append(items, sum)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Store) reply(w http.ResponseWriter, status int, fn func() (any, error)) {
	v, err := fn()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, status, v)
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, errBody("unsupported_media_type", "Content-Type must be application/json"))
		return false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, errBody("request_too_large", "request body is too large"))
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad_request", "invalid JSON: "+err.Error()))
		return false
	}
	if dec.More() {
		writeJSON(w, http.StatusBadRequest, errBody("bad_request", "invalid JSON: data after the object"))
		return false
	}
	return true
}

func errBody(code, msg string) map[string]any {
	return map[string]any{"error": map[string]string{"code": code, "message": msg}}
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody("not_found", "workflow not found"))
	case errors.Is(err, ErrInvalid):
		writeJSON(w, http.StatusBadRequest, errBody("bad_request", strings.TrimPrefix(err.Error(), "invalid: ")))
	case errors.Is(err, ErrConflict):
		writeJSON(w, http.StatusConflict, errBody("conflict", strings.TrimPrefix(err.Error(), "conflict: ")))
	default:
		writeJSON(w, http.StatusInternalServerError, errBody("internal", "internal error"))
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, errBody("method_not_allowed", "method not allowed"))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
