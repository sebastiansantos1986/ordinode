package api

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// userStore is a core.Store that only implements what core's UserService
// needs (users, sessions, audit); everything else panics through the nil
// embedded interface. It lets the API tests run the real UserService.
type userStore struct {
	core.Store
	mu       sync.Mutex
	users    map[string]core.User
	sessions map[string]core.Session
	audit    []core.AuditEvent
}

func newUserStore() *userStore {
	return &userStore{users: map[string]core.User{}, sessions: map[string]core.Session{}}
}

func nf(what string) error { return fmt.Errorf("%s: %w", what, core.ErrNotFound) }

func (s *userStore) CreateUser(_ context.Context, u *core.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[u.ID]; ok {
		return core.ErrConflict
	}
	for _, o := range s.users {
		if strings.EqualFold(o.Username, u.Username) {
			return core.ErrConflict
		}
	}
	s.users[u.ID] = *u
	return nil
}

func (s *userStore) GetUser(_ context.Context, id string) (*core.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return nil, nf("user")
	}
	return &u, nil
}

func (s *userStore) GetUserByUsername(_ context.Context, name string) (*core.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if strings.EqualFold(u.Username, name) {
			return &u, nil
		}
	}
	return nil, nf("user")
}

func (s *userStore) ListUsers(_ context.Context, p core.Page) ([]core.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.User
	for _, u := range s.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	p = p.Normalize()
	if p.Offset >= len(out) {
		return nil, nil
	}
	out = out[p.Offset:]
	if len(out) > p.Limit {
		out = out[:p.Limit]
	}
	return out, nil
}

func (s *userStore) CountUsers(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users), nil
}

func (s *userStore) UpdateUser(_ context.Context, u *core.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.users[u.ID]
	if !ok {
		return nf("user")
	}
	n := *u
	n.Username, n.CreatedAt = cur.Username, cur.CreatedAt
	s.users[u.ID] = n
	return nil
}

func (s *userStore) DeleteUser(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[id]; !ok {
		return nf("user")
	}
	delete(s.users, id)
	for k, v := range s.sessions {
		if v.UserID == id {
			delete(s.sessions, k)
		}
	}
	return nil
}

func (s *userStore) CreateSession(_ context.Context, sess *core.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[sess.UserID]; !ok {
		return nf("user")
	}
	if _, ok := s.sessions[sess.ID]; ok {
		return core.ErrConflict
	}
	s.sessions[sess.ID] = *sess
	return nil
}

func (s *userStore) GetSession(_ context.Context, id string) (*core.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[id]
	if !ok {
		return nil, nf("session")
	}
	return &v, nil
}

func (s *userStore) TouchSession(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[id]
	if !ok {
		return nf("session")
	}
	v.LastSeenAt = at
	s.sessions[id] = v
	return nil
}

func (s *userStore) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return nf("session")
	}
	delete(s.sessions, id)
	return nil
}

func (s *userStore) DeleteUserSessions(_ context.Context, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.sessions {
		if v.UserID == userID {
			delete(s.sessions, k)
			n++
		}
	}
	return n, nil
}

func (s *userStore) DeleteExpiredSessions(_ context.Context, expiredAt, idleBefore time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.sessions {
		if !v.ExpiresAt.After(expiredAt) || !v.LastSeenAt.After(idleBefore) {
			delete(s.sessions, k)
			n++
		}
	}
	return n, nil
}

func (s *userStore) AddAuditEvent(_ context.Context, e *core.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit = append(s.audit, *e)
	return nil
}

func (s *userStore) events(action string) []core.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.AuditEvent
	for _, e := range s.audit {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}
