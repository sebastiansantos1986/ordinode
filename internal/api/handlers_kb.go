package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Knowledge-base searches with no article (GitHub issue #23). The console
// searches the knowledge base on the client; a search that finds nothing is
// posted here so the writers know which articles are missing. Any signed-in
// user (viewers too) may post a query; only admins may read the list. The
// list holds the newest KBMissLimit distinct queries (compared
// case-insensitively), in the settings store under SettingKBUnmatched.

// pathKBUnmatched is the endpoint (POST: any signed-in user; GET: admins).
const pathKBUnmatched = core.PathAPIPrefix + "kb/unmatched-searches"

// SettingKBUnmatched is the settings key of the list ([]KBMiss JSON).
const SettingKBUnmatched = "kb.unmatched_searches"

// KBMissLimit is how many distinct queries are kept; KBMissMaxLen is the
// longest query stored (in characters, after trimming).
const (
	KBMissLimit  = 200
	KBMissMaxLen = 120
)

// SettingStore is the small JSON settings store (core.FleetStore's
// GetSetting/PutSetting). GetSetting answers core.ErrNotFound when unset.
type SettingStore interface {
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
}

// KBMiss is one knowledge-base search that found no article.
type KBMiss struct {
	Query  string    `json:"query"`
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
}

// KBMissRequest is the POST body.
type KBMissRequest struct {
	Query string `json:"query"`
}

// kbMu serializes the read-modify-write of the list (one server process).
var kbMu sync.Mutex

func (a *API) registerKBRoutes() {
	a.handle(pathKBUnmatched, route{http.MethodGet: a.adminOnly(a.listKBMisses), http.MethodPost: a.addKBMiss})
}

// cleanKBQuery strips control characters, collapses white space, trims and
// cuts the query to KBMissMaxLen characters.
func cleanKBQuery(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\ufeff' || r == '\u200b' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > KBMissMaxLen {
		s = strings.TrimSpace(string(r[:KBMissMaxLen]))
	}
	return s
}

func (a *API) kbStore(w http.ResponseWriter, r *http.Request) SettingStore {
	s := a.cfg.Settings
	if !a.available(w, r, s) {
		return nil
	}
	return s
}

func readKBMisses(ctx context.Context, s SettingStore) ([]KBMiss, error) {
	b, err := s.GetSetting(ctx, SettingKBUnmatched)
	if errors.Is(err, core.ErrNotFound) {
		return []KBMiss{}, nil
	}
	if err != nil {
		return nil, err
	}
	var out []KBMiss
	if err := json.Unmarshal(b, &out); err != nil {
		return []KBMiss{}, nil // a damaged list starts again
	}
	if out == nil {
		out = []KBMiss{}
	}
	return out, nil
}

func (a *API) listKBMisses(w http.ResponseWriter, r *http.Request) {
	s := a.kbStore(w, r)
	if s == nil {
		return
	}
	items, err := readKBMisses(r.Context(), s)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) addKBMiss(w http.ResponseWriter, r *http.Request) {
	s := a.kbStore(w, r)
	if s == nil {
		return
	}
	var req KBMissRequest
	if err := decodeJSONLimit(w, r, &req, false, 4<<10); err != nil {
		a.fail(w, r, err)
		return
	}
	q := cleanKBQuery(req.Query)
	if q == "" {
		a.fail(w, r, fmt.Errorf("query is empty: %w", core.ErrInvalid))
		return
	}
	kbMu.Lock()
	defer kbMu.Unlock()
	items, err := readKBMisses(r.Context(), s)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	now := time.Now().UTC()
	entry := KBMiss{Query: q, Count: 1, LastAt: now}
	rest := make([]KBMiss, 0, len(items)+1)
	for _, it := range items {
		if strings.EqualFold(it.Query, q) {
			entry.Count = it.Count + 1
			continue
		}
		rest = append(rest, it)
	}
	items = append([]KBMiss{entry}, rest...)
	if len(items) > KBMissLimit {
		items = items[:KBMissLimit]
	}
	b, _ := json.Marshal(items)
	if err := s.PutSetting(r.Context(), SettingKBUnmatched, b, now); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
