package auth

// Opt-in session state. It follows supplied session start, use and end reports
// and alerts when an ended session is used again or one session ID is reported
// for two users. Off until session_state.enabled is true.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	defaultStateSessions      = 20000
	maxStateSessions          = 200000
	defaultStateExpiryMinutes = 12 * 60
	maxStateExpiryMinutes     = 30 * 24 * 60
	maxSessionLabel           = 256
	maxSessionOtherUsers      = 8
	sessionClockSkew          = 5 * time.Minute
)

type sessionUser struct{ id, name string }

// different is true only when the same kind of label disagrees. A user known
// only by ID and one known only by name stay unknown, not different.
func (u sessionUser) different(v sessionUser) bool {
	if u.id != "" && v.id != "" {
		return u.id != v.id
	}
	return u.name != "" && v.name != "" && u.name != v.name
}

func (u sessionUser) label() string {
	if u.name != "" {
		return u.name
	}
	return u.id
}

type trackedSession struct {
	user     sessionUser
	scope    core.ReportScope
	lastSeen time.Time // receipt time, for expiry
	endedAt  time.Time // zero while the session is not known to have ended
	alerted  bool      // one use-after-end alert for each reported end
	others   map[string]bool
}

type sessionState struct {
	mu       sync.Mutex
	sessions *lru.Cache[string, *trackedSession]
	expiry   time.Duration
	status   SessionStateStatus
}

// SessionStateStatus is process-local. Unidentified counts reports that lacked
// a usable session ID or user, so they were not checked.
type SessionStateStatus struct {
	Enabled       bool
	Capacity      int
	Tracked       int
	Evicted       int64
	UsedAfterEnd  int64
	UserConflicts int64
	Unidentified  int64
}

func newSessionState(settings map[string]interface{}) (*sessionState, error) {
	raw, set := settings["session_state"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("session_state must be a settings block")
	}
	enabled, ok := block["enabled"].(bool)
	if !ok {
		return nil, fmt.Errorf("session_state.enabled must be true or false")
	}
	if !enabled {
		return nil, nil
	}
	number := func(key string, fallback, high int) (int, error) {
		raw, set := block[key]
		if !set {
			return fallback, nil
		}
		value, ok := raw.(int)
		if !ok || value < 1 || value > high {
			return 0, fmt.Errorf("session_state.%s must be a whole number from 1 to %d", key, high)
		}
		return value, nil
	}
	capacity, err := number("max_sessions", defaultStateSessions, maxStateSessions)
	if err != nil {
		return nil, err
	}
	minutes, err := number("expiry_minutes", defaultStateExpiryMinutes, maxStateExpiryMinutes)
	if err != nil {
		return nil, err
	}
	cache, err := lru.New[string, *trackedSession](capacity)
	if err != nil {
		return nil, err
	}
	return &sessionState{
		sessions: cache,
		expiry:   time.Duration(minutes) * time.Minute,
		status:   SessionStateStatus{Enabled: true, Capacity: capacity},
	}, nil
}

// SessionStateStatus combines the response-eligible and observation-only lanes.
func (f *Fortress) SessionStateStatus() SessionStateStatus {
	var total SessionStateStatus
	for _, lane := range []*Fortress{f, f.observations} {
		if lane == nil || lane.sessionState == nil {
			continue
		}
		s := lane.sessionState
		s.mu.Lock()
		total.Enabled = true
		total.Capacity += s.status.Capacity
		total.Tracked += s.sessions.Len()
		total.Evicted += s.status.Evicted
		total.UsedAfterEnd += s.status.UsedAfterEnd
		total.UserConflicts += s.status.UserConflicts
		total.Unidentified += s.status.Unidentified
		s.mu.Unlock()
	}
	return total
}

func sessionLabel(value string) string {
	if len(value) > maxSessionLabel || strings.EqualFold(value, "unknown") {
		return ""
	}
	return strings.TrimSpace(value)
}

// reportedTime uses the source's own event_time so a delayed report of earlier
// activity is not read as use after the end. A future time falls back to receipt.
func reportedTime(event *core.SecurityEvent, now time.Time) (at time.Time, fromSource bool) {
	at, err := time.Parse(time.RFC3339, getStringDetail(event, "event_time"))
	if err != nil || at.After(now.Add(sessionClockSkew)) {
		return now, false
	}
	return at, true
}

// happenedAfter orders a report against a stored change. Two equal source times
// have no known order. Two reports without one are in receipt order, even when
// the clock did not advance between them.
func happenedAfter(at time.Time, fromSource bool, change time.Time) bool {
	return at.After(change) || !fromSource && at.Equal(change)
}

func (f *Fortress) trackSessionState(event *core.SecurityEvent) {
	s := f.sessionState
	if s == nil {
		return
	}
	ended := false
	switch event.Type {
	case "login_success", "auth_success", "session_activity", "token_usage", "api_key_usage":
	case "logout":
		ended = true
	default:
		return
	}
	user := sessionUser{sessionLabel(getStringDetail(event, "user_id")), strings.ToLower(sessionLabel(getStringDetail(event, "username")))}
	id := sessionLabel(getStringDetail(event, "session_id"))
	scope, scoped := core.AdvisoryScope(event)
	now := time.Now()
	at, fromSource := reportedTime(event, now)

	if ended && getStringDetail(event, "session_scope") == "all" {
		s.endAll(scope, scoped, user, at)
		return
	}
	reused, other := s.observe(core.HistoryKey(event, id, ""), id, scope, scoped, user, ended, at, fromSource, now)
	if !reused && other == "" {
		return
	}
	sum := sha256.Sum256([]byte(id))
	ref := hex.EncodeToString(sum[:6]) // the session ID itself may be usable as a credential
	if reused {
		f.raiseAlert(event, core.SeverityHigh,
			"Session Used After It Ended",
			fmt.Sprintf("Session %s for user %q was reported in use after the source reported that it ended. "+
				"Check whether the session was really revoked, and who is using it.", ref, truncate(user.label(), 120)),
			"session_used_after_end")
	}
	if other != "" {
		f.raiseAlert(event, core.SeverityHigh,
			"Session Reported for a Different User",
			fmt.Sprintf("Session %s was first reported for user %q and is now reported for user %q. "+
				"One session should belong to one user. This can mean session theft or a fault in the source.",
				ref, truncate(other, 120), truncate(user.label(), 120)),
			"session_user_conflict")
	}
}

func (s *sessionState) observe(key, id string, scope core.ReportScope, scoped bool, user sessionUser, ended bool, at time.Time, fromSource bool, now time.Time) (reused bool, other string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || !scoped || user == (sessionUser{}) {
		s.status.Unidentified++
		return false, ""
	}
	rec, found := s.sessions.Get(key)
	if found && now.Sub(rec.lastSeen) > s.expiry {
		s.sessions.Remove(key)
		found = false
	}
	if !found {
		rec = &trackedSession{user: user, scope: scope}
		if s.sessions.Add(key, rec) {
			s.status.Evicted++
		}
	}
	rec.lastSeen = now
	if rec.user.different(user) {
		// The first user keeps the session, so a second user can neither take
		// it over nor end it.
		who := user.id + "\x00" + user.name
		if rec.others[who] || len(rec.others) >= maxSessionOtherUsers {
			return false, ""
		}
		if rec.others == nil {
			rec.others = map[string]bool{}
		}
		rec.others[who] = true
		s.status.UserConflicts++
		return false, rec.user.label()
	}
	if rec.user.id == "" {
		rec.user.id = user.id
	}
	if rec.user.name == "" {
		rec.user.name = user.name
	}
	if ended {
		rec.end(at)
		return false, ""
	}
	if rec.endedAt.IsZero() || !happenedAfter(at, fromSource, rec.endedAt) || rec.alerted {
		return false, ""
	}
	rec.alerted = true
	s.status.UsedAfterEnd++
	return true, ""
}

func (r *trackedSession) end(at time.Time) {
	if r.endedAt.IsZero() || at.After(r.endedAt) {
		r.endedAt, r.alerted = at, false
	}
}

// endAll applies a report that every session of one user was cleared. Sessions
// this module never saw cannot be marked.
func (s *sessionState) endAll(scope core.ReportScope, scoped bool, user sessionUser, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !scoped || user == (sessionUser{}) {
		s.status.Unidentified++
		return
	}
	for _, rec := range s.sessions.Values() {
		same := rec.user.id != "" && rec.user.id == user.id ||
			(rec.user.id == "" || user.id == "") && rec.user.name != "" && rec.user.name == user.name
		if same && rec.scope == scope {
			rec.end(at)
		}
	}
}
