package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// maxBodyBytes bounds every request body (32 MiB, see doc.go).
const maxBodyBytes = 32 << 20

// Profile limits: the payload delivered to devices (decoded .mobileconfig,
// or the Windows items) may be at most maxProfileBytes; a JSON profile body
// (base64 inflates by 4/3) at most maxProfileJSONBytes.
const (
	maxProfileBytes     = 1 << 20
	maxProfileJSONBytes = 2 << 20
)

// Content types.
const (
	contentTypeJSON         = "application/json"
	contentTypeMobileConfig = "application/x-apple-aspen-config"
)

// Request-level errors (not service sentinels).
var (
	errUnsupportedMedia = errors.New("unsupported media type")
	errTooLarge         = errors.New("request body too large")
	errProfileTooLarge  = fmt.Errorf("profile payload exceeds the 1 MiB (%d bytes) limit: %w", maxProfileBytes, errTooLarge)
)

func (a *API) writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		a.log.Error("api: encode response", "err", err)
		w.Header().Set("Content-Type", contentTypeJSON)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":{"code":"internal","message":"internal error"}}`+"\n")
		return
	}
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (a *API) writeError(w http.ResponseWriter, _ *http.Request, status int, code, msg string) {
	a.writeJSON(w, status, ErrorBody{Error: ErrorDetail{Code: code, Message: msg}})
}

// fail maps err to the documented status/code. Messages of 5xx errors are
// never exposed; they are logged instead.
func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code := http.StatusInternalServerError, "internal"
	switch {
	case errors.Is(err, errTooLarge):
		status, code = http.StatusRequestEntityTooLarge, "request_too_large"
	case errors.Is(err, errUnsupportedMedia):
		status, code = http.StatusUnsupportedMediaType, "unsupported_media_type"
	case errors.Is(err, core.ErrNotFound):
		status, code = http.StatusNotFound, "not_found"
	case errors.Is(err, core.ErrConflict):
		status, code = http.StatusConflict, "conflict"
	case errors.Is(err, core.ErrInvalid):
		status, code = http.StatusBadRequest, "bad_request"
	case errors.Is(err, core.ErrUnauthorized):
		status, code = http.StatusUnauthorized, "unauthorized"
	case errors.Is(err, core.ErrNotImplemented):
		status, code = http.StatusNotImplemented, "not_implemented"
	}
	msg := err.Error()
	switch status {
	case http.StatusInternalServerError:
		a.log.Error("api: request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		msg = "internal error"
	case http.StatusNotImplemented:
		msg = "not implemented"
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mdm"`)
	}
	a.writeError(w, r, status, code, msg)
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf(format+": %w", append(args, core.ErrInvalid)...)
}

// mediaType returns the request's media type ("" when absent).
func mediaType(r *http.Request) (string, error) {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return "", nil
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return "", fmt.Errorf("malformed Content-Type: %w", errUnsupportedMedia)
	}
	return strings.ToLower(mt), nil
}

// readBody reads the (size-limited) request body.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return readBodyLimit(w, r, maxBodyBytes)
}

// readBodyLimit reads at most limit bytes of request body.
func readBodyLimit(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, fmt.Errorf("body exceeds %d bytes: %w", limit, errTooLarge)
		}
		return nil, invalidf("reading body")
	}
	return body, nil
}

// decodeJSON decodes a required JSON body into dst. When optional is true an
// empty body (no bytes) leaves dst untouched.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, optional bool) error {
	return decodeJSONLimit(w, r, dst, optional, maxBodyBytes)
}

// decodeJSONLimit is decodeJSON with a body limit of limit bytes.
func decodeJSONLimit(w http.ResponseWriter, r *http.Request, dst any, optional bool, limit int64) error {
	mt, err := mediaType(r)
	if err != nil {
		return err
	}
	body, err := readBodyLimit(w, r, limit)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if optional {
			return nil
		}
		return invalidf("request body is required")
	}
	if mt != contentTypeJSON {
		return fmt.Errorf("Content-Type must be %s: %w", contentTypeJSON, errUnsupportedMedia)
	}
	return unmarshalStrict(body, dst)
}

func unmarshalStrict(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return invalidf("invalid JSON body: %s", jsonErrMessage(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalidf("invalid JSON body: trailing data after JSON value")
	}
	return nil
}

func jsonErrMessage(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("syntax error at offset %d", se.Offset)
	case errors.As(err, &te):
		if te.Field != "" {
			return fmt.Sprintf("field %q must be %s", te.Field, te.Type.String())
		}
		return "value has wrong type " + te.Value
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected end of input"
	}
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "json: ")
	return msg
}

// parsePage reads ?limit=&offset= and normalizes them.
func parsePage(q url.Values) (core.Page, error) {
	var p core.Page
	var err error
	if p.Limit, err = intParam(q, "limit"); err != nil {
		return p, err
	}
	if p.Offset, err = intParam(q, "offset"); err != nil {
		return p, err
	}
	return p.Normalize(), nil
}

func intParam(q url.Values, name string) (int, error) {
	v := q.Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, invalidf("query parameter %q must be a non-negative integer", name)
	}
	return n, nil
}

// listResponse builds the paginated envelope.
func listResponse[T any](items []T, p core.Page) ListResponse[T] {
	if items == nil {
		items = []T{}
	}
	resp := ListResponse[T]{Items: items}
	if len(items) == p.Limit && p.Limit > 0 {
		next := p.Offset + len(items)
		resp.NextOffset = &next
	}
	return resp
}

// itemsResponse builds an unpaginated envelope.
func itemsResponse[T any](items []T) ListResponse[T] {
	if items == nil {
		items = []T{}
	}
	return ListResponse[T]{Items: items}
}

func parsePlatform(q url.Values) (core.Platform, error) {
	v := core.Platform(q.Get("platform"))
	if v != "" && !v.Valid() {
		return "", invalidf("unknown platform %q", string(v))
	}
	return v, nil
}

func validCommandStatus(s core.CommandStatus) bool {
	switch s {
	case core.CommandQueued, core.CommandSent, core.CommandAcknowledged,
		core.CommandError, core.CommandNotNow, core.CommandCanceled:
		return true
	}
	return false
}

// parseStatuses reads repeatable ?status= (comma separated values allowed).
func parseStatuses(q url.Values) ([]core.CommandStatus, error) {
	var out []core.CommandStatus
	for _, v := range q["status"] {
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			st := core.CommandStatus(s)
			if !validCommandStatus(st) {
				return nil, invalidf("unknown command status %q", s)
			}
			out = append(out, st)
		}
	}
	return out, nil
}
