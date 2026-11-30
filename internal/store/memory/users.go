package memory

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// --- Console users -----------------------------------------------------------

func (s *Store) CreateUser(ctx context.Context, u *core.User) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[u.ID]; ok {
		return conflict("user id already exists")
	}
	for _, o := range s.users {
		if strings.EqualFold(o.Username, u.Username) {
			return conflict("username already exists")
		}
	}
	s.users[u.ID] = cloneUser(u)
	return nil
}

func (s *Store) GetUser(ctx context.Context, id string) (*core.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[id]
	if !ok {
		return nil, notFound("user", id)
	}
	return cloneUser(u), nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*core.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if strings.EqualFold(u.Username, username) {
			return cloneUser(u), nil
		}
	}
	return nil, notFound("user", "by username")
}

func (s *Store) ListUsers(ctx context.Context, p core.Page) ([]core.User, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]*core.User, 0, len(s.users))
	for _, u := range s.users {
		all = append(all, u)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Username != all[j].Username {
			return all[i].Username < all[j].Username
		}
		return all[i].ID < all[j].ID
	})
	lo, hi := page(p, len(all))
	out := make([]core.User, 0, hi-lo)
	for _, u := range all[lo:hi] {
		out = append(out, *cloneUser(u))
	}
	return out, nil
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	if err := ctxErr(ctx); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users), nil
}

func (s *Store) UpdateUser(ctx context.Context, u *core.User) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.users[u.ID]
	if !ok {
		return notFound("user", u.ID)
	}
	n := cloneUser(u)
	n.Username = cur.Username
	n.CreatedAt = cur.CreatedAt
	s.users[u.ID] = n
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[id]; !ok {
		return notFound("user", id)
	}
	delete(s.users, id)
	for sid, sess := range s.sessions {
		if sess.UserID == id {
			delete(s.sessions, sid)
		}
	}
	return nil
}

// --- Console sessions --------------------------------------------------------

func (s *Store) CreateSession(ctx context.Context, sess *core.Session) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[sess.ID]; ok {
		return conflict("session id already exists")
	}
	if _, ok := s.users[sess.UserID]; !ok {
		return notFound("user", sess.UserID)
	}
	s.sessions[sess.ID] = cloneSession(sess)
	return nil
}

func (s *Store) GetSession(ctx context.Context, id string) (*core.Session, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, notFound("session", "by id")
	}
	return cloneSession(sess), nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return notFound("session", "by id")
	}
	sess.LastSeenAt = utc(at)
	return nil
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return notFound("session", "by id")
	}
	delete(s.sessions, id)
	return nil
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) (int, error) {
	if err := ctxErr(ctx); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, id)
			n++
		}
	}
	return n, nil
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, expiredAt, idleBefore time.Time) (int, error) {
	if err := ctxErr(ctx); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.sessions {
		if !sess.ExpiresAt.After(expiredAt) || !sess.LastSeenAt.After(idleBefore) {
			delete(s.sessions, id)
			n++
		}
	}
	return n, nil
}
