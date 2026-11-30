package core

import (
	"context"
	"sort"
	"strings"
	"time"
)

// Users and sessions of fakeStore (same semantics as internal/store/memory).

func (s *fakeStore) CreateUser(_ context.Context, u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[u.ID]; ok {
		return ErrConflict
	}
	for _, o := range s.users {
		if strings.EqualFold(o.Username, u.Username) {
			return ErrConflict
		}
	}
	c := clone(*u)
	s.users[u.ID] = &c
	return nil
}

func (s *fakeStore) GetUser(_ context.Context, id string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return nil, nf("user")
	}
	c := clone(*u)
	return &c, nil
}

func (s *fakeStore) GetUserByUsername(_ context.Context, name string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if strings.EqualFold(u.Username, name) {
			c := clone(*u)
			return &c, nil
		}
	}
	return nil, nf("user")
}

func (s *fakeStore) ListUsers(_ context.Context, p Page) ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []User
	for _, u := range s.users {
		out = append(out, clone(*u))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Username != out[j].Username {
			return out[i].Username < out[j].Username
		}
		return out[i].ID < out[j].ID
	})
	return page(out, p), nil
}

func (s *fakeStore) CountUsers(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users), nil
}

func (s *fakeStore) UpdateUser(_ context.Context, u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.users[u.ID]
	if !ok {
		return nf("user")
	}
	c := clone(*u)
	c.Username, c.CreatedAt = cur.Username, cur.CreatedAt
	s.users[u.ID] = &c
	return nil
}

func (s *fakeStore) DeleteUser(_ context.Context, id string) error {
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

func (s *fakeStore) CreateSession(_ context.Context, sess *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[sess.ID]; ok {
		return ErrConflict
	}
	if _, ok := s.users[sess.UserID]; !ok {
		return nf("user")
	}
	c := *sess
	s.sessions[sess.ID] = &c
	return nil
}

func (s *fakeStore) GetSession(_ context.Context, id string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, nf("session")
	}
	c := *sess
	return &c, nil
}

func (s *fakeStore) TouchSession(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nf("session")
	}
	sess.LastSeenAt = at
	return nil
}

func (s *fakeStore) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return nf("session")
	}
	delete(s.sessions, id)
	return nil
}

func (s *fakeStore) DeleteUserSessions(_ context.Context, userID string) (int, error) {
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

func (s *fakeStore) DeleteExpiredSessions(_ context.Context, expiredAt, idleBefore time.Time) (int, error) {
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

func (s *fakeStore) sessionCount(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.sessions {
		if v.UserID == userID {
			n++
		}
	}
	return n
}
