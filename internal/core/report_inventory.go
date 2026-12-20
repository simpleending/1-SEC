package core

import (
	"fmt"
	"strings"
	"time"
)

// Expected reports never grant authority. Only locally configured keys can
// occupy slots. Each slot retains a timestamp and an outcome, never a payload.
type reportSlot struct {
	expected map[string]string
	at       time.Time
	state    InputState
	conflict bool
}

type InventorySummary struct {
	Expected        int `json:"expected"`
	ReportedMatches int `json:"reported_matches"`
	Different       int `json:"different"`
	Unknown         int `json:"unknown"`
	Stale           int `json:"stale"`
}

// ConfigureInventory reads an optional, exact per-asset comparison policy.
// Validate before installing a new table. An absent setting keeps prior
// integrations working without inventing a coverage denominator.
func (m *InputMonitor) ConfigureInventory(settings map[string]any, name string, keys ...string) error {
	raw, exists := settings[name]
	var slots map[string]*reportSlot
	if exists {
		entries, ok := raw.(map[string]any)
		if !ok || len(entries) == 0 || len(entries) > 4096 {
			return fmt.Errorf("%s requires 1 to 4096 named entries", name)
		}
		slots = make(map[string]*reportSlot, len(entries))
		for id, row := range entries {
			values, ok := row.(map[string]any)
			if !ok || !validLabel(id) || len(values) != len(keys) {
				return fmt.Errorf("invalid %s entry, require %s", name, strings.Join(keys, ", "))
			}
			slot := &reportSlot{expected: make(map[string]string, len(keys))}
			for _, k := range keys {
				v, ok := values[k].(string)
				if !ok || !validLabel(v) {
					return fmt.Errorf("%s requires a nonempty string for %s", name, k)
				}
				slot.expected[k] = v
			}
			slots[id] = slot
		}
	}
	m.mu.Lock()
	m.slots = slots
	m.mu.Unlock()
	return nil
}

func validLabel(v string) bool { return v != "" && len(v) <= 512 && strings.TrimSpace(v) == v }

// RecordInventory compares reported fields exactly. A stale receipt cannot
// refresh a newer observation. Equal-time disagreements stay unknown until
// the next distinct sample. Undated observations cannot establish a match.
func (m *InputMonitor) RecordInventory(e *SecurityEvent, idKey string, state InputState) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	defer func() { m.recordLocked(state, now) }()
	if m.slots == nil {
		return false
	}
	id, _ := e.Details[idKey].(string)
	slot, ok := m.slots[id]
	if !ok {
		if state == InputReported {
			state = InputUnavailable
		}
		return false
	}
	age := ReportAge(e, "observed_at", now, 24*time.Hour)
	if age == InputMissing || age == InputInconsistent {
		state = age
		slot.conflict = true
		return false
	}
	at, _ := time.Parse(time.RFC3339, e.Details["observed_at"].(string))
	if at.Before(slot.at) {
		state = InputStale
		return false
	}
	if age == InputStale {
		state = age
	}
	mismatch := false
	if age == InputReported {
		for field, want := range slot.expected {
			got, _ := e.Details[field].(string)
			if got != "" && got != want {
				mismatch = true
			}
			if got == "" {
				state = InputMissing
			}
		}
		if mismatch {
			state = InputInconsistent
		}
	}
	if at.Equal(slot.at) {
		if state != slot.state {
			slot.conflict = true
		}
		if slot.conflict {
			state = InputInconsistent
		}
		return false
	}
	slot.at = at
	slot.state = state
	slot.conflict = false
	return mismatch
}

func (m *InputMonitor) inventoryLocked(now time.Time) *InventorySummary {
	if m.slots == nil {
		return nil
	}
	s := &InventorySummary{Expected: len(m.slots)}
	for _, v := range m.slots {
		switch {
		case v.at.IsZero() || v.conflict || v.at.After(now):
			s.Unknown++
		case now.Sub(v.at) > 24*time.Hour:
			s.Unknown++
			s.Stale++
		case v.state == InputReported:
			s.ReportedMatches++
		case v.state == InputInconsistent:
			s.Different++
		default:
			s.Unknown++
		}
	}
	return s
}
