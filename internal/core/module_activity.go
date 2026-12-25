package core

import (
	"sync"
	"time"
)

// How long one event may stay inside a module before the module counts as
// stuck, and how recent the last event must be to count as working.
const (
	moduleStuckAfter  = 30 * time.Second
	moduleRecentEvent = 5 * time.Minute
)

// ModuleActivity reports what a module's event handler did. "working" means it
// returned from a recent event, not that it detected or would detect anything.
type ModuleActivity struct {
	State      string     `json:"state"` // not_running, stuck, failing, working or quiet
	Handled    uint64     `json:"events_handled"`
	Failed     uint64     `json:"events_failed"`
	InFlight   int        `json:"in_flight"`
	LastEvent  *time.Time `json:"last_event_finished,omitempty"`
	LastFailed *time.Time `json:"last_failure,omitempty"`
}

type moduleActivity struct {
	handled, failed      uint64
	next                 uint64
	running              map[uint64]time.Time
	lastDone, lastFailed time.Time
	lastWasFailure       bool
}

type moduleActivities struct {
	mu      sync.Mutex
	modules map[string]*moduleActivity
}

func (a *moduleActivities) begin(name string) (done func(failed bool)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.modules == nil {
		a.modules = map[string]*moduleActivity{}
	}
	m := a.modules[name]
	if m == nil {
		m = &moduleActivity{running: map[uint64]time.Time{}}
		a.modules[name] = m
	}
	m.next++
	id := m.next
	m.running[id] = time.Now()
	return func(failed bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(m.running, id)
		m.handled++
		m.lastDone, m.lastWasFailure = time.Now().UTC(), failed
		if failed {
			m.failed++
			m.lastFailed = m.lastDone
		}
	}
}

func (a *moduleActivities) report(name string, running bool, now time.Time) ModuleActivity {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := ModuleActivity{State: "quiet"}
	m := a.modules[name]
	stuck := false
	if m != nil {
		out.Handled, out.Failed, out.InFlight = m.handled, m.failed, len(m.running)
		if !m.lastDone.IsZero() {
			at := m.lastDone
			out.LastEvent = &at
		}
		if !m.lastFailed.IsZero() {
			at := m.lastFailed
			out.LastFailed = &at
		}
		for _, started := range m.running {
			stuck = stuck || now.Sub(started) > moduleStuckAfter
		}
	}
	switch {
	case !running:
		out.State = "not_running"
	case stuck:
		out.State = "stuck"
	case m != nil && m.lastWasFailure:
		out.State = "failing"
	case m != nil && !m.lastDone.IsZero() && now.Sub(m.lastDone) <= moduleRecentEvent:
		out.State = "working"
	}
	return out
}

// Activity reports one module's event handling since this engine started.
func (r *ModuleRegistry) Activity(name string) ModuleActivity {
	r.mu.RLock()
	running := r.active[name]
	r.mu.RUnlock()
	return r.activity.report(name, running, time.Now())
}

// Stuck lists running modules that have held one event for too long.
func (r *ModuleRegistry) Stuck() []string {
	var names []string
	for _, mod := range r.All() {
		if r.Activity(mod.Name()).State == "stuck" {
			names = append(names, mod.Name())
		}
	}
	return names
}

// EvidenceReporter lets a module show the state of its optional checks: what is
// loaded, how old it is, and what stays unknown. Values must be safe to show to
// a read-only key.
type EvidenceReporter interface {
	Evidence() map[string]any
}
