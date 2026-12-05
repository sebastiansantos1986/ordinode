package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Remote lock records (types_remotelock.go) live in the settings documents
// RemoteLockSettingPrefix+deviceID, written by internal/agentapi. Core needs
// them in the few places that delete devices or move agents between device
// records: a lock must never be orphaned there (the PC would stay locked)
// nor silently dropped (the agent would be told to unlock).
//
// remoteLockMu serializes every read-modify-write of those records between
// core and agentapi (single replica). Lock order: device locks (core) or
// agentapi's Service.mu first, then remoteLockMu; never the other way.
var remoteLockMu sync.Mutex

// LockRemoteLocks takes the remote lock record mutex; call the returned
// function to release it.
func LockRemoteLocks() func() {
	remoteLockMu.Lock()
	return remoteLockMu.Unlock
}

// RemoteLockSettings is the part of FullStore that holds lock records.
type RemoteLockSettings interface {
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
}

// remoteLockRecord is a lock record as core sees it: the public fields plus
// the raw document (agentapi's private fields are kept untouched).
type remoteLockRecord struct {
	RemoteLock
	Forgotten bool `json:"forgotten,omitempty"`
	raw       map[string]json.RawMessage
}

// loadRemoteLockRecord reads deviceID's record; nil when none or "null".
func loadRemoteLockRecord(ctx context.Context, st RemoteLockSettings, deviceID string) (*remoteLockRecord, error) {
	if st == nil {
		return nil, nil
	}
	b, err := st.GetSetting(ctx, RemoteLockSettingPrefix+deviceID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remote lock record: %w", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return nil, nil // "null" (cleared)
	}
	r := &remoteLockRecord{raw: raw}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("remote lock record: %w", err)
	}
	return r, nil
}

// RemoteLockEngagedOn returns ErrRemoteLockEngaged (name in the message)
// when deviceID's lock is engaged. The caller holds LockRemoteLocks.
func RemoteLockEngagedOn(ctx context.Context, st RemoteLockSettings, deviceID, name string) error {
	r, err := loadRemoteLockRecord(ctx, st, deviceID)
	if err != nil {
		return err
	}
	if r != nil && !r.Forgotten && r.Engaged() {
		if name == "" {
			name = deviceID
		}
		return ErrRemoteLockEngaged(name)
	}
	return nil
}

// MoveRemoteLock moves the lock record of device from to device to, when an
// agent moves between device records (link approval, admin link, merge of
// an agent-only device into its MDM record): the lock follows the agent
// that enforces it. Returns the moved lock (nil when from has none).
// ErrConflict when to has an engaged lock of its own. A forgotten record
// (tombstone) stays where it is. The caller holds LockRemoteLocks and audits
// "remote_lock.moved".
func MoveRemoteLock(ctx context.Context, st RemoteLockSettings, from, to string, at time.Time) (*RemoteLock, error) {
	if st == nil || from == to {
		return nil, nil
	}
	src, err := loadRemoteLockRecord(ctx, st, from)
	if err != nil || src == nil || src.Forgotten || src.ID == "" {
		return nil, err
	}
	dst, err := loadRemoteLockRecord(ctx, st, to)
	if err != nil {
		return nil, err
	}
	if dst != nil && !dst.Forgotten && dst.Engaged() {
		return nil, fmt.Errorf("device %s has a remote lock of its own (unlock it first): %w", to, ErrConflict)
	}
	id, _ := json.Marshal(to)
	src.raw["device_id"] = id
	b, err := json.Marshal(src.raw)
	if err != nil {
		return nil, err
	}
	if err := st.PutSetting(ctx, RemoteLockSettingPrefix+to, b, at); err != nil {
		return nil, err
	}
	if err := st.PutSetting(ctx, RemoteLockSettingPrefix+from, []byte("null"), at); err != nil {
		return nil, err
	}
	l := src.RemoteLock
	l.DeviceID = to
	return &l, nil
}

// clearRemoteLockOnDelete clears the record of a deleted device. A
// forgotten lock's tombstone is kept (it holds the sealed unlock code of a
// PC that may still be locked). The caller holds LockRemoteLocks.
func clearRemoteLockOnDelete(ctx context.Context, st RemoteLockSettings, deviceID string, at time.Time) error {
	r, err := loadRemoteLockRecord(ctx, st, deviceID)
	if err != nil || r == nil || r.Forgotten {
		return err
	}
	return st.PutSetting(ctx, RemoteLockSettingPrefix+deviceID, []byte("null"), at)
}
