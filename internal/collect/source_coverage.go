package collect

import (
	"reflect"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// A bounded, local projection of the existing embedded file readers. It does
// not enumerate files or create readers. Stage counts are events, whereas
// Lines counts file records: one line can generate zero or several events.
const maxCoverageSources = 128
const readerTTL = 15 * time.Second

type sourceSlot struct {
	declared core.CollectorConfig
	witness  *sourceWitness
}
type sourceWitnessKey struct{}
type sourceWitness struct {
	mu                                 sync.Mutex
	startFailed                        bool // until a later attempt succeeds
	stopped, impaired, lastUnconfirmed bool
	lastCheck, lastLine                time.Time
	lines, unconfirmed                 uint64
	recordsLeft, filesLeft             uint64
}

func (w *sourceWitness) failed(yes bool) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.startFailed = yes
	w.mu.Unlock()
}

func (w *sourceWitness) stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
}
func (w *sourceWitness) check(impaired, line, confirmed bool) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastCheck = time.Now().UTC()
	w.impaired = impaired
	if line {
		w.lastLine = w.lastCheck
		w.lines++
		w.lastUnconfirmed = !confirmed
		if !confirmed {
			w.unconfirmed++
		}
	}
}
func coverageKind(kind string) string {
	switch kind {
	case "nginx", "pfsense", "github", "falco", "tetragon", "sysmon", "wazuh", "osquery", "okta", "keycloak", "entra", "office365", "aws_posture", "aws_s3", "cluster_posture", "windows_events", "mail", "imap", "firewall", "suricata", "zeek", "netflow", "vpc_flow":
		return kind
	case "auth", "authlog", "windows_signins", "macos_signins", "journald":
		return "auth"
	case "json", "jsonlog":
		return "json"
	case "iis", "haproxy":
		return "nginx" // the same records
	default:
		return "other"
	}
}

// UnknownStages stays JSON null; the reader cannot attribute an aggregate broker
// counter or an alert from a different source to this individual record.
type UnknownStages struct {
	Produced     *uint64 `json:"produced"`
	Acknowledged *uint64 `json:"broker_acknowledged"`
	Processed    *uint64 `json:"processed"`
	Emitted      *uint64 `json:"emitted"`
	Delivered    *uint64 `json:"delivered"`
	Dropped      *uint64 `json:"dropped"`
	Backlog      *uint64 `json:"backlog"`
}
type SourceRow struct {
	// Slot is one-based, valid only within this engine configuration.
	Slot        int           `json:"slot"`
	Kind        string        `json:"kind"`
	State       string        `json:"reader_state"`
	Reason      string        `json:"reason"`
	LastCheck   *time.Time    `json:"last_reader_check"`
	LastLine    *time.Time    `json:"last_line_at"`
	Lines       *uint64       `json:"lines"`
	Unconfirmed *uint64       `json:"unconfirmed_lines"`
	RecordsLeft uint64        `json:"records_left_out,omitempty"`
	FilesLeft   uint64        `json:"files_left_out,omitempty"`
	Receipt     UnknownStages `json:"event_stages"`
}
type SourceLedger struct {
	Schema     int         `json:"schema"`
	State      string      `json:"configuration"`
	Expected   int         `json:"declared"`
	Omitted    int         `json:"omitted"`
	TTLSeconds int         `json:"reader_ttl_seconds"`
	Rows       []SourceRow `json:"rows"`
}

func (m *Manager) SourceCoverage(cfg core.CollectorsConfig, now time.Time) SourceLedger {
	g := SourceLedger{Schema: 1, Expected: len(cfg.Sources), TTLSeconds: int(readerTTL / time.Second), Rows: []SourceRow{}, State: "declared"}
	if !cfg.Enabled {
		g.State = "off"
		return g
	}
	if len(cfg.Sources) == 0 {
		g.State = "no_denominator"
		return g
	}
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
	}
	n := min(len(cfg.Sources), maxCoverageSources)
	g.Omitted = len(cfg.Sources) - n
	for i := 0; i < n; i++ {
		d := cfg.Sources[i]
		r := SourceRow{Slot: i + 1, Kind: coverageKind(d.Type), State: "unreported", Reason: "not_started"}
		switch {
		case pollsRemote(r.Kind) || r.Kind == "other":
			r.State, r.Reason = "unsupported", "not_a_file_reader"
		case m != nil && i < len(m.coverage) && reflect.DeepEqual(m.coverage[i].declared, d) && m.coverage[i].witness != nil:
			m.coverage[i].witness.project(&r, now)
		}
		g.Rows = append(g.Rows, r)
	}
	return g
}
func (w *sourceWitness) project(r *SourceRow, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r.RecordsLeft, r.FilesLeft = w.recordsLeft, w.filesLeft
	if !w.lastCheck.IsZero() {
		t := w.lastCheck
		r.LastCheck = &t
		a, b := w.lines, w.unconfirmed
		r.Lines, r.Unconfirmed = &a, &b
	}
	if !w.lastLine.IsZero() {
		t := w.lastLine
		r.LastLine = &t
	}
	switch {
	case w.startFailed:
		r.State, r.Reason = "partial", "start_failed"
	case w.stopped:
		r.State, r.Reason = "partial", "reader_stopped"
	case w.lastCheck.IsZero():
		r.State, r.Reason = "unreported", "awaiting_first_check"
	case now.Before(w.lastCheck):
		r.State, r.Reason = "unknown", "clock_inconsistent"
	case now.Sub(w.lastCheck) > readerTTL:
		r.State, r.Reason = "stale", "reader_check_overdue"
	case w.impaired:
		r.State, r.Reason = "partial", "reader_impaired"
	case w.lastUnconfirmed:
		r.State, r.Reason = "partial", "unconfirmed_input"
	case w.lines == 0:
		r.State, r.Reason = "fresh", "readable_quiet"
	default:
		r.State, r.Reason = "fresh", "readable"
	}
}
