package omadm

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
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
	deviceID  string
	sessionID string
	lastSeen  time.Time // written under sessionStore.mu

	nextMsgID  int                  // next server MsgID
	refs       map[string]opRef     // "<serverMsgID>/<CmdID>" -> op
	commands   map[string]*inflight // command ID -> state
	reported   map[string]bool      // commands already reported in this session
	maxMsgSize int                  // client MaxMsgSize (0 = not announced)

	// Retransmission cache: the last client MsgID, a hash of that message
	// and our answer to it (nil when the answer exceeded maxCachedResponse).
	lastClientMsgID string
	lastClientHash  [32]byte
	lastResponse    []byte
	ended           bool

	// stale marks a throwaway session answering a follow-up message of a
	// session that is no longer the device's live one: it gets Statuses and
	// Final only, never commands.
	stale bool
}

func refKey(msgID, cmdID string) string { return msgID + "/" + cmdID }

func newSession(deviceID, sessionID string, now time.Time) *session {
	return &session{
		deviceID: deviceID, sessionID: sessionID, lastSeen: now,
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
	s.lastClientMsgID, s.lastClientHash, s.lastResponse, s.ended = "", [32]byte{}, nil, false
}

func (s *session) takeMsgID() string {
	id := strconv.Itoa(s.nextMsgID)
	s.nextMsgID++
	return id
}

// deviceSessions is the per-device slot. mu serializes every request of the
// device, so at most one response per device is being built at any time and
// a session is never replaced while one of its requests is in progress.
type deviceSessions struct {
	mu   sync.Mutex
	refs int      // requests holding or waiting for mu (under sessionStore.mu)
	cur  *session // the device's only live session (nil = none)
}

// sessionStore is the in-memory session table with TTL expiry. Each device
// has at most ONE live session: a message with a new SessionID replaces
// (evicts) the previous session. Commands in flight in the evicted session
// stay "sent" in core and are offered to the new session, so a command is
// never in flight in two live sessions at once.
type sessionStore struct {
	mu        sync.Mutex
	ttl       time.Duration
	devices   map[string]*deviceSessions
	lastSweep time.Time
}

func newSessionStore(ttl time.Duration) *sessionStore {
	return &sessionStore{ttl: ttl, devices: map[string]*deviceSessions{}}
}

// acquire locks the device's slot and returns its session for sessionID,
// creating it (and evicting any other session of the device) if absent or
// expired. A follow-up message (starting == false, i.e. client MsgID != 1)
// of a session other than the live one does not evict it: it gets a stale
// throwaway session. The second result reports whether the session is new.
// release must be called when the request is done.
func (st *sessionStore) acquire(deviceID, sessionID string, starting bool, now time.Time) (sess *session, isNew bool, release func()) {
	st.mu.Lock()
	if now.Sub(st.lastSweep) > st.ttl/2 {
		for k, ds := range st.devices {
			if ds.refs == 0 && (ds.cur == nil || now.Sub(ds.cur.lastSeen) > st.ttl) {
				delete(st.devices, k)
			}
		}
		st.lastSweep = now
	}
	ds, ok := st.devices[deviceID]
	if !ok {
		ds = &deviceSessions{}
		st.devices[deviceID] = ds
	}
	ds.refs++
	st.mu.Unlock()

	ds.mu.Lock()
	release = func() {
		ds.mu.Unlock()
		st.mu.Lock()
		ds.refs--
		st.mu.Unlock()
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	c := ds.cur
	live := c != nil && now.Sub(c.lastSeen) <= st.ttl
	if live && strings.EqualFold(c.sessionID, sessionID) {
		c.lastSeen = now
		return c, false, release
	}
	if live && !starting {
		s := newSession(deviceID, sessionID, now)
		s.stale = true
		return s, true, release
	}
	ds.cur = newSession(deviceID, sessionID, now)
	return ds.cur, true, release
}

// len returns the number of live sessions.
func (st *sessionStore) len() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for _, ds := range st.devices {
		if ds.cur != nil {
			n++
		}
	}
	return n
}
