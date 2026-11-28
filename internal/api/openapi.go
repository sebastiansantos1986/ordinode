package api

import (
	_ "embed"
	"net/url"
)

// openAPISpec is the OpenAPI 3 description of this API, served at
// GET /api/v1/openapi.json.
//
//go:embed openapi.json
var openAPISpec []byte

// OpenAPISpec returns a copy of the embedded OpenAPI 3 document.
func OpenAPISpec() []byte {
	return append([]byte(nil), openAPISpec...)
}

// serverHost returns the host name of baseURL (as core.WindowsEnrollURL does).
func serverHost(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return baseURL
}
