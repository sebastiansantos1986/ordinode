package omadm

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"mdm/internal/core"
)

// Session state is kept in process memory. LIMITATION: with more than one
// replica the follow-up messages of a session must reach the same replica
// (sticky sessions by client certificate / source IP), otherwise Status and
// Results of in-flight commands are not correlated; the commands then stay
// "sent" and are re-delivered in the next session.

// opRef identifies one op of one in-flight command.
type opRef struct {
	commandID string
	op        int
}

// inflight tracks a delivered command until every op has a status.
type inflight struct {
	cmd       core.Command
	results   []core.WindowsOpResult
	hasStatus []bool
	hasResult []bool
}

func (f *inflight) complete() bool {
	for _, ok := range f.hasStatus {
		if !ok {
			return false
		}
	}
	return true
}

type session struct {
	mu sync.Mutex

	key       string
	deviceID  string
	sessionID string
	lastSeen  time.Time

	nextMsgID  int                  // next server MsgID
	refs       map[string]opRef     // "<serverMsgID>/<CmdID>" -> op
	commands   map[string]*inflight // command ID -> state
	reported   map[string]bool      // commands already reported in this session
	maxMsgSize int                  // client MaxMsgSize (0 = not announced)

	// Retransmission cache: the last client MsgID and our answer to it.
	lastClientMsgID string
	lastResponse    []byte
	ended           bool
}

func refKey(msgID, cmdID string) string { return msgID + "/" + cmdID }

func newSession(key, deviceID, sessionID string, now time.Time) *session {
	return &session{
		key: key, deviceID: deviceID, sessionID: sessionID, lastSeen: now,
		nextMsgID: 1, refs: map[string]opRef{}, commands: map[string]*inflight{},
		reported: map[string]bool{},
	}
}

// reset clears the state for a restarted session (client MsgID 1 again).
func (s *session) reset() {
	s.nextMsgID = 1
	s.refs = map[string]opRef{}
	s.commands = map[string]*inflight{}
	s.reported = map[string]bool{}
	s.maxMsgSize = 0
	s.lastClientMsgID, s.lastResponse, s.ended = "", nil, false
}

func (s *session) takeMsgID() string {
	id := strconv.Itoa(s.nextMsgID)
	s.nextMsgID++
	return id
}

// sessionStore is the in-memory session table with TTL expiry.
type sessionStore struct {
	mu        sync.Mutex
	ttl       time.Duration
	sessions  map[string]*session
	lastSweep time.Time
}

func newSessionStore(ttl time.Duration) *sessionStore {
	return &sessionStore{ttl: ttl, sessions: map[string]*session{}}
}

func sessionKey(deviceID, sessionID string) string {
	return deviceID + "|" + strings.ToLower(sessionID)
}

// get returns the live session for key, creating it if absent or expired.
// The second result reports whether the session is new.
func (st *sessionStore) get(deviceID, sessionID string, now time.Time) (*session, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if now.Sub(st.lastSweep) > st.ttl/2 {
		for k, s := range st.sessions {
			if now.Sub(s.lastSeenLocked()) > st.ttl {
				delete(st.sessions, k)
			}
		}
		st.lastSweep = now
	}
	key := sessionKey(deviceID, sessionID)
	if s, ok := st.sessions[key]; ok && now.Sub(s.lastSeenLocked()) <= st.ttl {
		return s, false
	}
	s := newSession(key, deviceID, sessionID, now)
	st.sessions[key] = s
	return s, true
}

func (st *sessionStore) remove(s *session) {
	st.mu.Lock()
	if cur, ok := st.sessions[s.key]; ok && cur == s {
		delete(st.sessions, s.key)
	}
	st.mu.Unlock()
}

func (st *sessionStore) len() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.sessions)
}

// lastSeenLocked reads lastSeen. lastSeen is written under the store lock
// too (see touch), so the store lock suffices.
func (s *session) lastSeenLocked() time.Time { return s.lastSeen }

func (st *sessionStore) touch(s *session, now time.Time) {
	st.mu.Lock()
	s.lastSeen = now
	st.mu.Unlock()
}
