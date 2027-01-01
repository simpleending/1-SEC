package core

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// InputState describes a selected input at receipt. It never authorizes a response.
type InputState string

const (
	InputReported     InputState = "reported"
	InputMissing      InputState = "missing"
	InputTruncated    InputState = "truncated"
	InputUnavailable  InputState = "unavailable"
	InputStale        InputState = "stale"
	InputInconsistent InputState = "inconsistent"
)

// InputSummary is process-local. No request values, identifiers or source clocks are exported.
type InputSummary struct {
	Inventory    *InventorySummary `json:"inventory,omitempty"`
	Samples      uint64            `json:"samples"`
	Reported     uint64            `json:"reported"`
	Missing      uint64            `json:"missing"`
	Truncated    uint64            `json:"truncated"`
	Unavailable  uint64            `json:"unavailable"`
	Stale        uint64            `json:"stale"`
	Inconsistent uint64            `json:"inconsistent"`
	Last         InputState        `json:"last,omitempty"`
	LastReceipt  *time.Time        `json:"last_receipt,omitempty"`
}

type InputReporter interface{ InputSummary() InputSummary }

// InputMonitor counts one outcome per selected sample, independent of alerts and routing metrics.
type InputMonitor struct {
	mu      sync.Mutex
	summary InputSummary
	receipt time.Time
	slots   map[string]*reportSlot
}

func (m *InputMonitor) RecordInput(state InputState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordLocked(state, time.Now().UTC())
}

func (m *InputMonitor) recordLocked(state InputState, now time.Time) {
	s := &m.summary
	switch state {
	case InputReported:
		s.Reported++
	case InputMissing:
		s.Missing++
	case InputTruncated:
		s.Truncated++
	case InputStale:
		s.Stale++
	case InputInconsistent:
		s.Inconsistent++
	default:
		state = InputUnavailable
		s.Unavailable++
	}
	s.Last = state
	s.Samples++
	m.receipt = now
}

func (m *InputMonitor) InputSummary() InputSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.summary
	s.Inventory = m.inventoryLocked(time.Now().UTC())
	if !m.receipt.IsZero() {
		at := m.receipt
		s.LastReceipt = &at
	}
	return s
}

// ReportedFields checks presence only. Values are neither retained nor trusted.
func ReportedFields(e *SecurityEvent, names ...string) InputState {
	for _, k := range names {
		v, _ := e.Details[k].(string)
		if strings.TrimSpace(v) == "" {
			return InputMissing
		}
	}
	return InputReported
}

// InputCount accepts ordinary in-process and JSON counts without rounding fractions.
func InputCount(e *SecurityEvent, key string) (int64, bool) {
	const max = 1<<53 - 1
	switch n := e.Details[key].(type) {
	case int:
		return int64(n), n >= 0 && int64(n) <= max
	case int64:
		return n, n >= 0 && n <= max
	case float64:
		if n >= 0 && n <= max && math.Trunc(n) == n {
			return int64(n), true
		}
	}
	return 0, false
}

// ReportAge evaluates an explicit source report time, never an ingestion timestamp.
func ReportAge(e *SecurityEvent, key string, now time.Time, maxAge time.Duration) InputState {
	raw, _ := e.Details[key].(string)
	if raw == "" {
		return InputMissing
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil || at.After(now) {
		return InputInconsistent
	}
	if now.Sub(at) > maxAge {
		return InputStale
	}
	return InputReported
}

// HistoryKey scopes a private detector baseline. Quoting each component
// keeps labels containing punctuation distinct. Never expose this key in output.
// Producers must supply stable, authenticated labels at the point of collection.
func HistoryKey(e *SecurityEvent, id, principal string) string {
	scope, ok := AdvisoryScope(e)
	// Preserve ordinary, unscoped local identifiers. Reserve the prefix even
	// when the upstream identifier starts with that prefix.
	if ok && scope == (ReportScope{}) && principal == "" && !strings.HasPrefix(id, "\x00") {
		return id
	}
	return fmt.Sprintf("\x00%t/%t/%q/%q/%q/%q/%q", ok, scope.ObservationOnly, scope.Sensor, scope.Host, scope.Tenant, principal, id)
}

// AccountName is the spelling under which a detector remembers a user name.
// Sign-in services and Windows ignore upper and lower case. Linux does not: Ana
// and ana can be two people there.
func AccountName(e *SecurityEvent, name string) string {
	name = strings.TrimSpace(name)
	if DetailText(e, LogKind) == "auth" || DetailText(e, "account_kind") == "linux" || DetailText(e, "syslog_app") != "" {
		return name
	}
	return strings.ToLower(name)
}

// ReportScope is an additional separation rule for advisory history.
// Tenant labels can separate reports but can never prove ownership.
type ReportScope struct {
	Tenant, Sensor, Host string
	ObservationOnly      bool
}

func AdvisoryScope(e *SecurityEvent) (ReportScope, bool) {
	s := ReportScope{ObservationOnly: !EventMayAffectLocalResponse(e)}
	if e.Sensor != nil {
		s.Sensor = e.Sensor.SensorID
		s.Host = e.Sensor.HostID
		if s.Sensor == "" || s.Host == "" {
			return s, false
		}
	}
	if _, exists := e.Details["tenant_id"]; exists {
		t, ok := tenantLabel(e).(string)
		if !ok || t == "" || len(t) > 128 || strings.TrimSpace(t) != t {
			return s, false
		}
		s.Tenant = t
	}
	return s, true
}
