package core

import (
	"errors"
	"slices"
	"strconv"
	"time"
)

// SignalExpectation is display metadata, not a grant. Both exact scopes must
// already belong to one observation-only credential. Pulse scopes are unique.
type SignalExpectation struct {
	Signal         SensorScope `json:"signal"`
	Pulse          SensorScope `json:"pulse"`
	CadenceSeconds int         `json:"cadence_seconds"`
	TTLSeconds     int         `json:"ttl_seconds"`
	OwnerRef       string      `json:"owner_ref,omitempty"`
}

const maxSignalExpectations = 16

func validateSignalExpectations(s SensorSpec) error {
	if len(s.ExpectedSignals) == 0 {
		return nil
	}
	if len(s.ExpectedSignals) > maxSignalExpectations || s.AllowLocalResponse {
		return errors.New("coverage profiles require an observation-only grant and at most 16 declared signals")
	}
	used := map[SensorScope]bool{}
	for _, d := range s.ExpectedSignals {
		if d.CadenceSeconds < 1 || d.CadenceSeconds > 86400 || d.TTLSeconds < d.CadenceSeconds || d.TTLSeconds > 86400 || (d.OwnerRef != "" && !validRoutingToken(d.OwnerRef)) {
			return errors.New("invalid signal cadence, TTL or owner reference")
		}
		for _, scope := range []SensorScope{d.Signal, d.Pulse} {
			if used[scope] || !slices.Contains(s.Scopes, scope) {
				return errors.New("signal and pulse require distinct, pre-authorized literal scopes")
			}
			used[scope] = true
		}
	}
	return nil
}

// ExporterWindow is an authenticated producer claim about the cadence interval
// ending at End. It does not attest detector work or delivery to any receiver.
type ExporterWindow struct {
	End      time.Time `json:"end"`
	Running  bool      `json:"running"`
	Produced uint64    `json:"produced"`
	Dropped  uint64    `json:"dropped"`
	Backlog  uint64    `json:"backlog"`
}
type signalWitness struct {
	acks                                 uint64
	lastAck, windowReceived, lastInvalid time.Time
	window                               ExporterWindow
	invalid                              bool
}

func parseExporterWindow(raw any, received time.Time) (ExporterWindow, bool) {
	m, ok := raw.(map[string]any)
	if !ok || len(m) != 6 {
		return ExporterWindow{}, false
	}
	if v, ok := m["format"].(string); !ok || v != "1sec.signal-window.v1" {
		return ExporterWindow{}, false
	}
	end, ok := m["end"].(string)
	if !ok || len(end) > 40 {
		return ExporterWindow{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, end)
	if err != nil || at.IsZero() || at.After(received) {
		return ExporterWindow{}, false
	}
	run, ok := m["running"].(bool)
	if !ok {
		return ExporterWindow{}, false
	}
	w := ExporterWindow{End: at.UTC(), Running: run}
	for _, f := range []struct {
		name string
		v    *uint64
	}{{"produced", &w.Produced}, {"dropped", &w.Dropped}, {"backlog", &w.Backlog}} {
		v, ok := m[f.name].(string)
		if !ok || len(v) == 0 || len(v) > 16 || (len(v) > 1 && v[0] == '0') {
			return ExporterWindow{}, false
		}
		n, err := strconv.ParseUint(v, 10, 53)
		if err != nil || strconv.FormatUint(n, 10) != v {
			return ExporterWindow{}, false
		}
		*f.v = uint64(n)
	}
	return w, true
}
func (rec *sensorRecord) witnessSignal(e *SecurityEvent, at time.Time) {
	scope := SensorScope{Module: e.Module, Type: e.Type}
	for _, d := range rec.ExpectedSignals {
		if scope != d.Signal && scope != d.Pulse {
			continue
		}
		if rec.coverage.signals == nil {
			rec.coverage.signals = make(map[SensorScope]*signalWitness)
		}
		w := rec.coverage.signals[d.Signal]
		if w == nil {
			w = new(signalWitness)
			rec.coverage.signals[d.Signal] = w
		}
		if scope == d.Signal {
			w.acks++
			w.lastAck = at
			return
		}
		p, ok := parseExporterWindow(e.Details["coverage_window"], at)
		if !ok {
			w.invalid = true
			w.lastInvalid = at
			return
		}
		if p.End.Before(w.window.End) {
			return
		}
		if p.End.Equal(w.window.End) {
			if p != w.window {
				w.invalid = true
				w.lastInvalid = at
			}
			return // identical retry may not extend freshness or clear a conflict
		}
		w.window = p
		w.windowReceived = at
		w.invalid = false
		return
	}
}

// SignalCoverageRow reports only one engine-owned grant at a time. Raw event payloads, caller identities,
// and credentials never enter this response. Unattested later stages stay null.
type SignalCoverageRow struct {
	SignalExpectation
	State              string          `json:"state"`
	NextAction         string          `json:"next_action"`
	BrokerAcknowledged uint64          `json:"signal_broker_acknowledged"`
	LastSignalAck      *time.Time      `json:"last_signal_broker_ack"`
	ProducerWindow     *ExporterWindow `json:"producer_reported_window"`
	WindowReceipt      *time.Time      `json:"window_received"`
	WindowAge          *int64          `json:"window_age_seconds"`
	Processed          *uint64         `json:"processed"`
	Emitted            *uint64         `json:"emitted"`
	Delivered          *uint64         `json:"delivered"`
}
type DeclaredSignalLedger struct {
	Schema      int    `json:"schema"`
	Sensor      string `json:"sensor"`
	Asset       string `json:"enrolled_asset"`
	Denominator string `json:"denominator"`
	Expected    int    `json:"expected"`
	// These labels describe stored grant configuration and lifecycle, not
	// proof of a working source, action authority, or end-to-end delivery.
	GrantState   string              `json:"grant_state"`
	GrantProfile string              `json:"grant_profile"`
	NextAction   string              `json:"next_action"`
	Rows         []SignalCoverageRow `json:"rows"`
}

func (r *SensorRegistry) DeclaredSignalCoverage(id string, now time.Time) (DeclaredSignalLedger, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[id]
	if !ok {
		return DeclaredSignalLedger{}, false
	}
	l := DeclaredSignalLedger{Schema: 1, Sensor: rec.ID, Asset: rec.HostID, Expected: len(rec.ExpectedSignals), Denominator: "declared", Rows: make([]SignalCoverageRow, 0, len(rec.ExpectedSignals))}
	if l.Expected == 0 {
		l.Denominator = "no_denominator"
	}
	l.GrantProfile = "observation_only"
	if rec.AllowLocalResponse {
		l.GrantProfile = "local_response_configured"
	}
	// Keep lifecycle visible even for a legacy grant with no signal rows.
	// Registry failure takes precedence over cached configuration/time.
	l.GrantState = "active"
	switch {
	case r.failed:
		l.GrantState, l.NextAction = "registry_unavailable", "check_registry"
	case rec.RevokedAt != nil:
		l.GrantState, l.NextAction = "revoked", "review_grant"
	case !now.Before(rec.ExpiresAt):
		l.GrantState, l.NextAction = "expired", "review_grant"
	case now.Before(rec.CreatedAt):
		l.GrantState, l.NextAction = "unknown", "check_clock"
	case rec.AllowLocalResponse:
		l.NextAction = "review_observation_only_profile"
	case l.Expected == 0:
		l.NextAction = "review_enrollment_profile"
	default:
		l.NextAction = "inspect_signal_rows"
	}
	for _, d := range rec.ExpectedSignals {
		row := SignalCoverageRow{SignalExpectation: d}
		w := rec.coverage.signals[d.Signal]
		if w == nil {
			w = &signalWitness{}
		}
		row.BrokerAcknowledged = w.acks
		if !w.lastAck.IsZero() {
			t := w.lastAck
			row.LastSignalAck = &t
		}
		if !w.windowReceived.IsZero() {
			p, t := w.window, w.windowReceived
			row.ProducerWindow = &p
			row.WindowReceipt = &t
			if !now.Before(t) && !now.Before(p.End) {
				age := int64(now.Sub(p.End) / time.Second)
				row.WindowAge = &age
			}
		}
		ttl := time.Duration(d.TTLSeconds) * time.Second
		switch {
		case r.failed:
			row.State, row.NextAction = "unavailable", "check_registry"
		case rec.RevokedAt != nil:
			row.State, row.NextAction = "revoked", "review_grant"
		case !now.Before(rec.ExpiresAt):
			row.State, row.NextAction = "expired", "review_grant"
		case (!w.windowReceived.IsZero() && row.WindowAge == nil) || now.Before(w.lastAck) || now.Before(w.lastInvalid):
			row.State, row.NextAction = "unknown", "check_clock"
		case !w.windowReceived.IsZero() && (now.Sub(w.window.End) > ttl || now.Sub(w.windowReceived) > ttl):
			row.State, row.NextAction = "stale", "check_exporter_and_transport"
		case w.windowReceived.IsZero() && !w.lastInvalid.IsZero() && now.Sub(w.lastInvalid) > ttl && (w.lastAck.IsZero() || now.Sub(w.lastAck) > ttl):
			row.State, row.NextAction = "stale", "check_exporter_and_transport"
		case w.invalid:
			row.State, row.NextAction = "unconfirmed", "check_window_version_and_fields"
		case w.windowReceived.IsZero() && !w.lastAck.IsZero() && now.Sub(w.lastAck) > ttl:
			row.State, row.NextAction = "stale", "check_exporter_and_transport"
		case w.windowReceived.IsZero() && w.acks != 0:
			row.State, row.NextAction = "unconfirmed", "check_exporter_pulse"
		case w.windowReceived.IsZero():
			row.State, row.NextAction = "unreported", "check_source_configuration"
		case !w.window.Running:
			row.State, row.NextAction = "stopped", "check_exporter"
		case w.window.Dropped != 0:
			row.State, row.NextAction = "dropped", "check_producer_drops"
		case w.window.Backlog != 0:
			row.State, row.NextAction = "backlogged", "check_producer_backlog"
		case w.window.Produced == 0 && w.lastAck.After(w.window.End.Add(-time.Duration(d.CadenceSeconds)*time.Second)):
			row.State, row.NextAction = "unconfirmed", "compare_window_and_signal_receipts"
		case w.window.Produced == 0:
			row.State, row.NextAction = "fresh_quiet", "none_for_this_window"
		default:
			row.State, row.NextAction = "reporting", "inspect_signal_receipts"
		}
		l.Rows = append(l.Rows, row)
	}
	return l, true
}
