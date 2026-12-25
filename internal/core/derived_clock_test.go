package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDerivedAlertClockEvidence(t *testing.T) {
	ev := NewSecurityEvent("demo", "http_request", SeverityInfo, "routine")
	ev.Source = "collector:demo"
	ev.ObservationOnly = true
	ev.Details["source_time_status"] = "reported"
	ev.Details["source_timestamp"] = "2024-01-12T06:15:00Z"
	ev.Details["path"] = "/test-private-field"
	derived := NewDerivedEvent(ev, "demo_module", "routine_note", SeverityInfo, "routine")
	ev.Details["source_timestamp"] = "unknown"
	alert := NewAlert(derived, "review", "fixture")
	m := alert.Metadata
	if !alert.ObservationOnly || len(alert.EventIDs) != 1 || alert.EventIDs[0] != derived.ID || m["parent_event_id"] != ev.ID ||
		m["parent_event_timestamp"] != ev.Timestamp.UTC().Format(time.RFC3339Nano) || m["event_timestamp"] != derived.Timestamp.UTC().Format(time.RFC3339Nano) || m["source_timestamp"] != "2024-01-12T06:15:00Z" || m["source_time_status"] != "reported" {
		t.Fatal(m)
	}
	raw, err := alert.Marshal()
	if err != nil || strings.Contains(string(raw), "test-private-field") {
		t.Fatal("copied request data")
	}
	unknown := NewAlert(NewDerivedEvent(ev, "demo_module", "routine_note", SeverityInfo, "routine"), "review", "fixture")
	if unknown.Metadata["source_time_status"] != "unknown" || unknown.Metadata["source_timestamp"] != nil {
		t.Fatal("invented clock")
	}
	wire, err := derived.Marshal()
	if err != nil || strings.Contains(string(wire), ev.ID) {
		t.Fatal("process link escaped")
	}
	if err := json.Unmarshal(wire, derived); err != nil {
		t.Fatal(err)
	}
	if after := NewAlert(derived, "review", "fixture"); after.Metadata["parent_event_id"] != nil || after.Metadata["source_timestamp"] != nil {
		t.Fatal("stale link after decode")
	}
}

// Somebody who sends an event gets an ID back and looks for its alerts with it.
func TestAlertNamesTheSubmittedEvent(t *testing.T) {
	for _, prefix := range []string{"", "ext-", "sensor-"} {
		event := NewSecurityEvent("external", "llm_input", SeverityInfo, "")
		event.ID = prefix + event.ID
		derived := NewDerivedEvent(event, "llm_firewall", "llm_threat_detected", SeverityHigh, "")
		if got := NewAlert(derived, "", "").Metadata["parent_event_id"]; got != event.ID {
			t.Errorf("%q: parent %v", event.ID, got)
		}
	}
}
