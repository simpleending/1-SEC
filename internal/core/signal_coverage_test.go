package core

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func signalSpec() SensorSpec {
	a, b := SensorScope{"demo", "items"}, SensorScope{"demo", "pulse"}
	d := SignalExpectation{a, b, 10, 30, "ops"}
	return SensorSpec{ID: "lab", HostID: "lab-asset", Scopes: []SensorScope{a, b}, ExpectedSignals: []SignalExpectation{d}}
}
func newSignalRegistry(t *testing.T, dir string) *SensorRegistry {
	t.Helper()
	r, err := NewSensorRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}
func TestSignalDeclarationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*SensorSpec)
	}{
		{"unknown scope", func(s *SensorSpec) { s.ExpectedSignals[0].Signal.Type = "not_granted" }},
		{"mixed action grant", func(s *SensorSpec) { s.AllowLocalResponse = true }},
		{"same pulse", func(s *SensorSpec) { s.ExpectedSignals[0].Pulse = s.ExpectedSignals[0].Signal }},
		{"clock missing", func(s *SensorSpec) { s.ExpectedSignals[0].CadenceSeconds = 0 }},
		{"ttl too small", func(s *SensorSpec) { s.ExpectedSignals[0].TTLSeconds = 1 }},
		{"ttl too big", func(s *SensorSpec) { s.ExpectedSignals[0].TTLSeconds = 100000 }},
		{"invalid owner", func(s *SensorSpec) { s.ExpectedSignals[0].OwnerRef = "contains email@" }},
		{"reused scope", func(s *SensorSpec) { s.ExpectedSignals = append(s.ExpectedSignals, s.ExpectedSignals[0]) }},
		{"too many", func(s *SensorSpec) { s.ExpectedSignals = make([]SignalExpectation, maxSignalExpectations+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := signalSpec()
			tc.change(&s)
			if validateSensorSpec(s) == nil {
				t.Fatal("accepted")
			}
		})
	}
	if err := validateSensorSpec(signalSpec()); err != nil {
		t.Fatal(err)
	}
}
func sampleWindow(at time.Time) map[string]any {
	return map[string]any{"format": "1sec.signal-window.v1", "end": at.UTC().Format(time.RFC3339Nano), "running": true, "produced": "0", "dropped": "0", "backlog": "0"}
}
func TestSignalWindowValidation(t *testing.T) {
	at := time.Now().UTC()
	for _, tc := range []struct {
		name, key string
		v         any
	}{{"extra", "raw", "secret"}, {"unknown version", "format", "2"}, {"fraction", "produced", "0.0001"}, {"rounded JSON number", "produced", float64(0)}, {"negative", "dropped", "-1"}, {"missing count", "backlog", nil}, {"zero-padded", "produced", "00"}, {"overflow", "backlog", "9007199254740992"}, {"future", "end", at.Add(time.Hour).Format(time.RFC3339Nano)}, {"bad bool", "running", "true"}} {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleWindow(at)
			m[tc.key] = tc.v
			if _, ok := parseExporterWindow(m, at); ok {
				t.Fatal("accepted")
			}
		})
	}
	m := sampleWindow(at)
	m["produced"] = "9007199254740991"
	w, ok := parseExporterWindow(m, at)
	if !ok || w.Produced != 9007199254740991 {
		t.Fatal(w, ok)
	}
}
func TestSignalLedgerClockOrderingAndScope(t *testing.T) {
	dir := t.TempDir()
	r := newSignalRegistry(t, dir)
	s := signalSpec()
	info, _, err := r.Enroll(s)
	if err != nil {
		t.Fatal(err)
	}
	other := newSignalRegistry(t, t.TempDir())
	_, _, err = other.Enroll(signalSpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.DeclaredSignalCoverage("other", time.Now()); ok {
		t.Fatal("unknown resolved")
	}
	src := s.ExpectedSignals[0]
	when := time.Now().UTC().Add(-time.Second)
	ack := func(scope SensorScope, details map[string]any) {
		t.Helper()
		e := &SecurityEvent{Module: scope.Module, Type: scope.Type, Details: details}
		if err := r.BindEvent(info, e); err != nil {
			t.Fatal(err)
		}
		other.ObserveBrokerAck(e, time.Time{})
		r.ObserveBrokerAck(e, time.Time{})
	}
	read := func(now time.Time, want string) SignalCoverageRow {
		t.Helper()
		l, ok := r.DeclaredSignalCoverage("lab", now)
		if !ok || l.Expected != 1 || l.Rows[0].State != want {
			t.Fatalf("want %s: %+v", want, l)
		}
		return l.Rows[0]
	}
	m := sampleWindow(when)
	pulse := func(m map[string]any) { ack(src.Pulse, map[string]any{"coverage_window": m, "unrelated": "secret"}) }
	pulse(m)
	initial := read(time.Now(), "fresh_quiet")
	pulse(m)
	row := read(time.Now(), "fresh_quiet")
	if !row.WindowReceipt.Equal(*initial.WindowReceipt) {
		t.Fatal("duplicate refreshed receipt")
	}
	read(when.Add(-time.Second), "unknown")
	read(when.Add(30*time.Second), "fresh_quiet")
	read(when.Add(30*time.Second+time.Nanosecond), "stale")
	m["backlog"] = "9"
	pulse(m)
	read(time.Now(), "unconfirmed")
	read(when.Add(35*time.Second), "stale")
	m["backlog"] = "0"
	pulse(m)
	read(time.Now(), "unconfirmed")
	newer := when.Add(100 * time.Millisecond)
	m = sampleWindow(newer)
	m["backlog"] = "2"
	pulse(m)
	read(time.Now(), "backlogged")
	m = sampleWindow(when)
	pulse(m)
	read(time.Now(), "backlogged")
	m = sampleWindow(newer.Add(time.Millisecond))
	m["produced"] = "2"
	pulse(m)
	read(time.Now(), "reporting")
	ack(src.Signal, map[string]any{"delivered": 99})
	row = read(time.Now(), "reporting")
	if row.BrokerAcknowledged != 1 || row.Delivered != nil || row.Processed != nil || row.Emitted != nil {
		t.Fatal(row)
	}
	m = sampleWindow(newer.Add(2 * time.Millisecond))
	pulse(m)
	read(time.Now(), "unconfirmed")
	l, _ := other.DeclaredSignalCoverage("lab", time.Now())
	if l.Rows[0].State != "unreported" || l.Rows[0].BrokerAcknowledged != 0 {
		t.Fatal("cross-registry receipt")
	}
	enc, _ := json.Marshal(l)
	if strings.Contains(string(enc), "secret") {
		t.Fatal("leak")
	}
	// Enrollment declarations survive restart; live witnesses do not.
	info.ExpectedSignals[0].OwnerRef = "mutated"
	s.ExpectedSignals[0].OwnerRef = "mutated"
	if r.List()[0].ExpectedSignals[0].OwnerRef != "ops" {
		t.Fatal("grant aliases caller or returned slices")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	read(time.Now(), "unavailable")
	r = newSignalRegistry(t, dir)
	read(time.Now(), "unreported")
	old := signalSpec()
	old.ID = "legacy"
	old.ExpectedSignals = nil
	legacy, _, err := r.Enroll(old)
	if err != nil {
		t.Fatal(err)
	}
	l, _ = r.DeclaredSignalCoverage(legacy.ID, time.Now())
	if l.Denominator != "no_denominator" || len(l.Rows) != 0 {
		t.Fatal(l)
	}
	// Bounds are on declarations, not untrusted incoming strings.
	cap := signalSpec()
	cap.ID = "bounded"
	cap.Scopes = nil
	cap.ExpectedSignals = nil
	for i := 0; i < maxSignalExpectations; i++ {
		sig, beat := SensorScope{"demo", fmt.Sprintf("item%d", i)}, SensorScope{"demo", fmt.Sprintf("pulse%d", i)}
		cap.Scopes = append(cap.Scopes, sig, beat)
		cap.ExpectedSignals = append(cap.ExpectedSignals, SignalExpectation{sig, beat, 1, 2, ""})
	}
	if _, _, err := r.Enroll(cap); err != nil {
		t.Fatal(err)
	}
	l, _ = r.DeclaredSignalCoverage(cap.ID, time.Now())
	if len(l.Rows) != 16 || !slices.EqualFunc(l.Rows, cap.ExpectedSignals, func(a SignalCoverageRow, b SignalExpectation) bool { return a.SignalExpectation == b }) {
		t.Fatal("denominator lost")
	}
}

func TestSignalParallelReadsAndDirectIntake(t *testing.T) {
	r := newSignalRegistry(t, t.TempDir())
	s := signalSpec()
	info, _, err := r.Enroll(s)
	if err != nil {
		t.Fatal(err)
	}
	a := s.ExpectedSignals[0].Signal
	b := s.ExpectedSignals[0].Pulse
	event := &SecurityEvent{Module: a.Module, Type: a.Type}
	if err := r.BindEvent(info, event); err != nil {
		t.Fatal(err)
	}
	// A derived event can carry existing provenance for other engine purposes,
	// but is not an HTTP input for another declared source.
	derived := NewDerivedEvent(event, b.Module, b.Type, SeverityInfo, "benign")
	derived.Details["coverage_window"] = sampleWindow(time.Now().UTC())
	r.ObserveBrokerAck(derived, time.Time{})
	// Attributes transformed after binding cannot change the attributed scope.
	event.Type = b.Type
	r.ObserveBrokerAck(event, time.Time{})
	event.Type = a.Type
	l, _ := r.DeclaredSignalCoverage("lab", time.Now())
	if l.Rows[0].State != "unreported" || l.Rows[0].WindowReceipt != nil {
		t.Fatal("non-intake event became source evidence")
	}
	// Restoring proof re-creates event provenance, not an intake receipt.
	var restored SecurityEvent
	bs, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(bs, &restored); err != nil || !r.VerifyEvent(&restored) {
		t.Fatal("restore failed", err)
	}
	r.ObserveBrokerAck(&restored, time.Time{})
	l, _ = r.DeclaredSignalCoverage("lab", time.Now())
	if l.Rows[0].BrokerAcknowledged != 0 {
		t.Fatal("replayed bus event became an HTTP acknowledgment")
	}
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 12 {
				e := &SecurityEvent{Module: a.Module, Type: a.Type}
				if err := r.BindEvent(info, e); err != nil {
					t.Error(err)
					return
				}
				r.ObserveBrokerAck(e, time.Time{})
				l, ok := r.DeclaredSignalCoverage("lab", time.Now())
				if !ok || len(l.Rows) != 1 || l.Rows[0].Delivered != nil {
					t.Error("incoherent view")
					return
				}
			}
		}()
	}
	group.Wait()
	if agg := r.ListWithIngressCoverage(time.Now()); len(agg) != 1 || agg[0].Coverage.BrokerAcknowledged != 96 {
		t.Fatal("grant count included non-intake receipts")
	}
	l, _ = r.DeclaredSignalCoverage("lab", time.Now())
	if l.Rows[0].BrokerAcknowledged != 96 || l.Rows[0].State != "unconfirmed" {
		t.Fatalf("lost receipt: %+v", l.Rows[0])
	}
	if l, _ = r.DeclaredSignalCoverage("lab", time.Now().Add(time.Minute)); l.Rows[0].State != "stale" {
		t.Fatal("data-only receipt failed to age")
	}
}
