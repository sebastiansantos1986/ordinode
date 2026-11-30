package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type openAPIDoc struct {
	OpenAPI string                                `json:"openapi"`
	Paths   map[string]map[string]json.RawMessage `json:"paths"`
}

func TestOpenAPISpecValid(t *testing.T) {
	var doc openAPIDoc
	if err := json.Unmarshal(OpenAPISpec(), &doc); err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.") {
		t.Fatalf("openapi = %q", doc.OpenAPI)
	}
	// Every documented endpoint of doc.go must be described.
	want := map[string][]string{
		"/info": {"get"}, "/devices": {"get"}, "/devices/{id}": {"delete", "get"},
		"/devices/{id}/unenroll": {"post"}, "/devices/{id}/inventory": {"get"},
		"/devices/{id}/enrollments": {"get"}, "/devices/{id}/commands": {"get", "post"},
		"/devices/{id}/assignments": {"get"}, "/commands": {"get"}, "/commands/{id}": {"get"},
		"/commands/{id}/cancel": {"post"}, "/profiles": {"get", "post"},
		"/profiles/{id}": {"delete", "get", "put"}, "/profiles/{id}/assignments": {"get"},
		"/profiles/{id}/assignments/{device_id}": {"delete", "put"},
		"/enrollment-tokens":                     {"get", "post"}, "/enrollment-tokens/{id}": {"delete", "get"},
		"/api-tokens": {"get", "post"}, "/api-tokens/{id}": {"delete"}, "/audit": {"get"},
		"/health": {"get"}, "/openapi.json": {"get"},
		"/auth/login": {"post"}, "/auth/logout": {"post"}, "/auth/me": {"get"},
		"/auth/password": {"post"}, "/auth/setup": {"get", "post"},
		"/users": {"get", "post"}, "/users/{id}": {"delete", "get", "patch"},
		"/users/{id}/password": {"post"},
	}
	for p, methods := range want {
		ops, ok := doc.Paths[p]
		if !ok {
			t.Errorf("path %s missing", p)
			continue
		}
		for _, m := range methods {
			if _, ok := ops[m]; !ok {
				t.Errorf("%s %s missing", m, p)
			}
		}
	}
	// Every $ref resolves.
	var anyDoc map[string]any
	_ = json.Unmarshal(OpenAPISpec(), &anyDoc)
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if r, ok := x["$ref"].(string); ok {
				parts := strings.Split(strings.TrimPrefix(r, "#/"), "/")
				var cur any = anyDoc
				for _, p := range parts {
					m, _ := cur.(map[string]any)
					cur = m[p]
				}
				if cur == nil {
					t.Errorf("unresolved $ref %s", r)
				}
			}
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(anyDoc)
}

// Every operation in the spec is routed (not the catch-all 404 and not 405).
func TestOpenAPIMatchesRoutes(t *testing.T) {
	var doc openAPIDoc
	if err := json.Unmarshal(OpenAPISpec(), &doc); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		for m := range doc.Paths[p] {
			if m == "parameters" {
				continue
			}
			url := "/api/v1" + strings.NewReplacer("{id}", "x1", "{device_id}", "d1").Replace(p)
			method := strings.ToUpper(m)
			var body any
			if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
				body = "{}"
			}
			w := h.do(method, url, body)
			if w.Code == http.StatusMethodNotAllowed {
				t.Errorf("%s %s -> 405", method, url)
			}
			if w.Code == http.StatusNotFound && bytes.Contains(w.Body.Bytes(), []byte("no such endpoint")) {
				t.Errorf("%s %s not routed", method, url)
			}
		}
	}
	// And the served document equals the embedded one.
	r := httptest.NewRequest("GET", "/api/v1/openapi.json", nil)
	w := httptest.NewRecorder()
	h.mux.ServeHTTP(w, r)
	if !bytes.Equal(w.Body.Bytes(), OpenAPISpec()) {
		t.Fatal("served spec differs from embedded")
	}
}
