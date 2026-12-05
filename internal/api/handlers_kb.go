package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Knowledge-base searches with no article (GitHub issue #23). The console
// searches the knowledge base on the client; a search that finds nothing is
// posted here so the writers know which articles are missing.
//
// POST: signed-in console users only (any role, viewers too; no API
// tokens), at most KBMissPerMinute per user (then 429). A user posting a
// query they already posted changes nothing. Each entry records who posted
// it and how many different users did; one user owns at most KBMissPerUser
// entries (their oldest goes first), so nobody can push everyone else's
// searches out of the list. GET: admins only. The list holds the newest
// KBMissLimit distinct queries (compared case-insensitively) in the
// settings store under SettingKBUnmatched.

// pathKBUnmatched is the endpoint (POST: console users; GET: admins).
const pathKBUnmatched = core.PathAPIPrefix + "kb/unmatched-searches"

// SettingKBUnmatched is the settings key of the list ([]KBMiss JSON).
const SettingKBUnmatched = "kb.unmatched_searches"

// Limits of the list.
const (
	KBMissLimit     = 200 // distinct queries kept
	KBMissMaxLen    = 120 // characters per query, after cleaning
	KBMissPerUser   = 20  // entries first posted by one user
	KBMissPerMinute = 10  // POSTs per user per minute
	kbMissMaxUsers  = 50  // user IDs remembered per entry (Count goes on)
)

// SettingStore is the small JSON settings store (core.FleetStore's
// GetSetting/PutSetting). GetSetting answers core.ErrNotFound when unset.
type SettingStore interface {
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
}

// KBMiss is one knowledge-base search that found no article.
type KBMiss struct {
	Query string `json:"query"`
	// Count is how many different users searched for it.
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
	// FirstBy (user ID) owns the entry (KBMissPerUser); LastBy and
	// LastByName are the most recent user who searched for it.
	FirstBy    string `json:"first_by"`
	LastBy     string `json:"last_by"`
	LastByName string `json:"last_by_name"`
	// Users are the IDs of the users who searched for it (the first
	// kbMissMaxUsers).
	Users []string `json:"users,omitempty"`
}

// KBMissRequest is the POST body.
type KBMissRequest struct {
	Query string `json:"query"`
}

func (a *API) registerKBRoutes() {
	a.handle(pathKBUnmatched, route{http.MethodGet: a.adminOnly(a.listKBMisses), http.MethodPost: a.addKBMiss})
}

// cleanKBQuery removes control and format characters (Cc and Cf: bidi
// overrides, zero-width joiners, word joiner...), turns white space into
// single spaces, trims and cuts the query to KBMissMaxLen characters.
func cleanKBQuery(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			if unicode.IsSpace(r) {
				return ' '
			}
			return -1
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
	p := principalFrom(r)
	if p == nil || p.kind != kindSession || p.user == nil {
		a.writeError(w, r, http.StatusForbidden, "forbidden", "only signed-in console users can report knowledge-base searches")
		return
	}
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
	uid, name := p.user.ID, p.user.DisplayName
	if name == "" {
		name = p.user.Username
	}
	if ok, wait := a.kbLimiter.allow(uid); !ok {
		retryAfter(w, wait)
		a.writeError(w, r, http.StatusTooManyRequests, "too_many_requests", "too many searches reported; try again later")
		return
	}

	a.kbMu.Lock()
	defer a.kbMu.Unlock()
	items, err := readKBMisses(r.Context(), s)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	idx := -1
	for i, it := range items {
		if strings.EqualFold(it.Query, q) {
			idx = i
			break
		}
	}
	var entry KBMiss
	if idx >= 0 {
		entry = items[idx]
		for _, u := range entry.Users {
			if u == uid {
				// The same user again: nothing changes (no rewrite).
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		entry.Count++
		if len(entry.Users) < kbMissMaxUsers {
			entry.Users = append(entry.Users, uid)
		}
		items = append(items[:idx], items[idx+1:]...)
	} else {
		entry = KBMiss{Query: q, Count: 1, FirstBy: uid, Users: []string{uid}}
		// One user owns at most KBMissPerUser entries: drop their oldest.
		owned := 0
		for _, it := range items {
			if it.FirstBy == uid {
				owned++
			}
		}
		for i := len(items) - 1; owned >= KBMissPerUser && i >= 0; i-- {
			if items[i].FirstBy == uid {
				items = append(items[:i], items[i+1:]...)
				owned--
			}
		}
	}
	now := time.Now().UTC()
	entry.LastAt, entry.LastBy, entry.LastByName = now, uid, name
	items = append([]KBMiss{entry}, items...)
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
