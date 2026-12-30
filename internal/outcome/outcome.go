// Package outcome records what an application says it did with a request that a
// detector flagged. Detection and enforcement are separate: the application or
// gateway reports the result, and nothing here verifies that report.
package outcome

import (
	"container/list"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	// ReportKey is the only event detail that can state an outcome.
	ReportKey = "enforcement_outcome"

	defaultTimeout  = 60 * time.Second
	maxTimeout      = 3600
	maxSources      = 32
	maxTracked      = 10000
	maxIDBytes      = 128
	maxOrigins      = 4
	lateReportGrace = 10 * time.Minute
)

type state int

const (
	pending state = iota
	blocked
	allowed
	contradictory
	unconfirmed
	stateCount
)

type entry struct {
	key, id    string
	flaggedAt  time.Time
	eventID    string
	finding    string
	severity   core.Severity
	sourceIP   string
	origins    []string
	allOrigins bool // false once more origins flagged this ID than are kept
	state      state
}

// Status counts flagged requests. Pending, Blocked, Allowed, Contradictory and
// Unconfirmed add up to Flagged. Every result is the application's own report.
type Status struct {
	Enabled       bool   `json:"enabled"`
	Evidence      string `json:"evidence,omitempty"`
	Flagged       uint64 `json:"flagged"`
	Pending       uint64 `json:"pending"`
	Blocked       uint64 `json:"blocked"`
	Allowed       uint64 `json:"allowed"`
	Contradictory uint64 `json:"contradictory"`
	Unconfirmed   uint64 `json:"unconfirmed"`
	Untracked     uint64 `json:"untracked"` // flagged without a usable request ID
	Evicted       uint64 `json:"evicted"`   // forgotten early because the table was full
	Rejected      uint64 `json:"rejected"`  // reports with an untrusted source or invalid value
}

// Tracker is safe for concurrent use. A nil Tracker is off.
type Tracker struct {
	module  string
	sources map[string]bool
	timeout time.Duration
	now     func() time.Time

	mu          sync.Mutex
	entries     map[string]*list.Element
	order       *list.List    // oldest first
	nextTimeout *list.Element // first entry that has not reached its timeout
	counts      [stateCount]uint64
	flagged     uint64
	untracked   uint64
	evicted     uint64
	rejected    uint64
}

// FromSettings returns nil when outcome_sources is not set.
func FromSettings(module string, settings map[string]interface{}) (*Tracker, error) {
	raw, set := settings["outcome_sources"]
	if !set || raw == nil {
		return nil, nil
	}
	var names []string
	switch list := raw.(type) {
	case []string:
		names = list
	case []interface{}:
		for _, item := range list {
			name, ok := item.(string)
			if !ok {
				return nil, errors.New("outcome_sources entries must be event source names")
			}
			names = append(names, name)
		}
	default:
		return nil, errors.New("outcome_sources must be a list of event source names")
	}
	if len(names) == 0 || len(names) > maxSources {
		return nil, fmt.Errorf("outcome_sources needs 1 to %d event source names", maxSources)
	}
	t := &Tracker{module: module, sources: map[string]bool{}, timeout: defaultTimeout, now: time.Now,
		entries: map[string]*list.Element{}, order: list.New()}
	for _, name := range names {
		if !usableID(name) {
			return nil, errors.New("outcome_sources has an invalid event source name")
		}
		if name == "external" || name == "syslog" {
			return nil, fmt.Errorf("outcome_sources cannot use %q because it does not identify one reporter", name)
		}
		t.sources[name] = true
	}
	if raw, set := settings["outcome_timeout_seconds"]; set {
		n, ok := raw.(int)
		if f, isFloat := raw.(float64); isFloat && f == float64(int(f)) {
			n, ok = int(f), true
		}
		if !ok || n < 1 || n > maxTimeout {
			return nil, fmt.Errorf("outcome_timeout_seconds must be a whole number from 1 to %d", maxTimeout)
		}
		t.timeout = time.Duration(n) * time.Second
	}
	return t, nil
}

func usableID(s string) bool {
	if s == "" || len(s) > maxIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._:/+=-", c) >= 0) {
			return false
		}
	}
	return true
}

// requestKey separates tenants so one tenant's report cannot settle another's request.
func requestKey(event *core.SecurityEvent) (key, id string) {
	id = event.RequestID
	if id == "" {
		id, _ = event.Details["request_id"].(string)
	}
	if !usableID(id) {
		return "", ""
	}
	tenant := ""
	if raw, set := event.Details["tenant_id"]; set {
		name, ok := raw.(string)
		if !ok || !usableID(name) {
			return "", ""
		}
		tenant = name
	}
	return tenant + "\x00" + id, id
}

// Flag remembers a request that a detector flagged. Several findings on the same
// request count once and keep the most severe one.
func (t *Tracker) Flag(event *core.SecurityEvent, finding string, severity core.Severity) {
	if t == nil {
		return
	}
	key, id := requestKey(event)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.sweep(now)
	if key == "" {
		t.untracked++
		return
	}
	if element, ok := t.entries[key]; ok {
		e := element.Value.(*entry)
		if severity > e.severity {
			e.severity, e.finding, e.eventID = severity, finding, event.ID
		}
		if !slices.Contains(e.origins, event.Source) {
			if len(e.origins) == maxOrigins {
				e.allOrigins = false
			} else {
				e.origins = append(e.origins, event.Source)
			}
		}
		return
	}
	if len(t.entries) >= maxTracked {
		oldest := t.order.Front()
		t.settleTimeout(oldest.Value.(*entry))
		t.remove(oldest)
		t.evicted++
	}
	e := &entry{key: key, id: id, flaggedAt: now, eventID: event.ID, finding: finding, severity: severity,
		sourceIP: event.SourceIP, origins: []string{event.Source}, allOrigins: true}
	element := t.order.PushBack(e)
	t.entries[key] = element
	if t.nextTimeout == nil {
		t.nextTimeout = element
	}
	t.flagged++
	t.counts[pending]++
}

func (t *Tracker) move(e *entry, to state) {
	t.counts[e.state]--
	t.counts[to]++
	e.state = to
}

func (t *Tracker) settleTimeout(e *entry) {
	if e.state == pending {
		t.move(e, unconfirmed)
	}
}

func (t *Tracker) remove(element *list.Element) {
	delete(t.entries, element.Value.(*entry).key)
	if element == t.nextTimeout {
		t.nextTimeout = element.Next()
	}
	t.order.Remove(element)
}

// sweep applies both deadlines before looking up a request. Reading Status
// must not extend the grace period for a later receipt or a reused ID.
// Entries share one timeout and are ordered by flag time. Advance the cursor
// once per entry, retaining each entry through its grace period.
func (t *Tracker) sweep(now time.Time) {
	for t.nextTimeout != nil {
		e := t.nextTimeout.Value.(*entry)
		if now.Sub(e.flaggedAt) < t.timeout {
			break
		}
		t.settleTimeout(e)
		t.nextTimeout = t.nextTimeout.Next()
	}
	for el := t.order.Front(); el != nil && el != t.nextTimeout; el = t.order.Front() {
		e := el.Value.(*entry)
		if now.Sub(e.flaggedAt) < t.timeout+lateReportGrace {
			break
		}
		t.remove(el)
	}
}

// Report applies an outcome event. It returns an event and alert only when a
// flagged request was reported as allowed, or when reports contradict each other.
func (t *Tracker) Report(event *core.SecurityEvent) (*core.SecurityEvent, *core.Alert) {
	if t == nil {
		return nil, nil
	}
	raw, stated := event.Details[ReportKey]
	if !stated {
		return nil, nil // an ordinary response; its status code proves nothing about enforcement
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.sweep(now)
	value, _ := raw.(string)
	to := pending
	switch value {
	case "blocked":
		to = blocked
	case "allowed", "completed":
		to = allowed
	}
	key, _ := requestKey(event)
	if to == pending || key == "" || !t.trusted(event) {
		t.rejected++
		return nil, nil
	}
	element, ok := t.entries[key]
	if !ok {
		return nil, nil // not flagged, or already forgotten
	}
	e := element.Value.(*entry)
	if !e.allOrigins || slices.Contains(e.origins, event.Source) {
		t.rejected++ // the flagged content's own source cannot vouch for it
		return nil, nil
	}
	previous := e.state
	switch {
	case previous == to || previous == contradictory:
		return nil, nil
	case previous == blocked || previous == allowed:
		to = contradictory
	}
	t.move(e, to)
	if to == blocked {
		return nil, nil
	}
	return t.alert(event, e, to)
}

// trusted requires a configured source. A sensor source also needs the matching
// sensor credential, which the engine verified before routing the event.
func (t *Tracker) trusted(event *core.SecurityEvent) bool {
	if !t.sources[event.Source] {
		return false
	}
	if id, sensor := strings.CutPrefix(event.Source, "sensor/"); sensor {
		return event.Sensor != nil && event.Sensor.SensorID == id
	}
	return true
}

func (t *Tracker) alert(report *core.SecurityEvent, e *entry, to state) (*core.SecurityEvent, *core.Alert) {
	kind, title, result := "flagged_request_allowed", "Flagged Request Was Not Blocked", "allowed_anyway"
	text := "A flagged request was allowed to continue, as reported by the application. Detection worked, but the request was not stopped."
	if to == contradictory {
		kind, title, result = "enforcement_outcome_conflict", "Conflicting Reports About a Flagged Request", "contradictory"
		text = "The application reported one flagged request as both blocked and allowed. Treat the request as not stopped until this is explained."
	}
	event := core.NewDerivedEvent(report, t.module, kind, e.severity, text)
	event.SourceIP, event.RequestID = e.sourceIP, e.id
	// An application's report is not strong enough evidence to trigger a response.
	event.ObservationOnly = true
	details := map[string]interface{}{
		"request_id": e.id, "outcome": result, "outcome_evidence": "reported by the application",
		"outcome_reporter": report.Source, "flagged_event_id": e.eventID, "flagged_type": e.finding,
	}
	alert := core.NewAlert(event, title, text)
	for key, value := range details {
		event.Details[key], alert.Metadata[key] = value, value
	}
	alert.Mitigations = []string{
		"Check that the application or gateway stops requests that this module flags",
		"Review what the request did after it was allowed",
		"Confirm that each request gets a unique ID that clients cannot choose",
	}
	return event, alert
}

// Status returns current counters after expiring overdue requests.
func (t *Tracker) Status() Status {
	if t == nil {
		return Status{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweep(t.now())
	return Status{Enabled: true, Evidence: "reported by the application", Flagged: t.flagged,
		Pending: t.counts[pending], Blocked: t.counts[blocked], Allowed: t.counts[allowed],
		Contradictory: t.counts[contradictory], Unconfirmed: t.counts[unconfirmed],
		Untracked: t.untracked, Evicted: t.evicted, Rejected: t.rejected}
}
