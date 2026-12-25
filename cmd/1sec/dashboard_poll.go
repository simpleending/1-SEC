package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	statusPath    = "/api/v1/status"
	metricsPath   = "/api/v1/metrics"
	alertsPath    = "/api/v1/alerts?limit=10"
	approvalPath  = "/api/v1/enforce/approvals/stats"
	monitorBudget = 5 * time.Second
)

type monitorRead func(context.Context, string) ([]byte, error)

func monitorReader(base, key string) monitorRead {
	return boundedDashboardReader(base, key, false)
}
func monitorViewReader(base, key string) monitorRead { return boundedDashboardReader(base, key, true) }
func boundedDashboardReader(base, key string, allowArray bool) monitorRead {
	validation := safeDashboardBase(base)
	client := core.NewAuthenticatedHTTPClient(monitorBudget)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context, path string) ([]byte, error) {
		if validation != nil {
			return nil, validation
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+path, nil)
		if err != nil {
			return nil, fmt.Errorf("invalid API address")
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("timed out")
			}
			return nil, fmt.Errorf("connection failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		const limit = 4 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || len(raw) > limit {
			return nil, fmt.Errorf("incomplete or oversized response")
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || (raw[0] != '{' && (!allowArray || raw[0] != '[')) || !json.Valid(raw) {
			return nil, fmt.Errorf("invalid response")
		}
		return raw, nil
	}
}

type monitorStatus struct {
	Holds           []core.GatewayHoldState `json:"gateway_holds"`
	FileSources     json.RawMessage         `json:"file_source_coverage"`
	FileReaders     json.RawMessage         `json:"file_readers"`
	SnapshotTime    json.RawMessage         `json:"timestamp"`
	Status, Version string
	Uptime          *int64                          `json:"uptime_secs"`
	Connected       *bool                           `json:"bus_connected"`
	Rust            string                          `json:"rust_engine"`
	Retained        *int64                          `json:"alerts_total"`
	Open            struct{ Critical, High *int64 } `json:"alerts_open"` // older engines leave it out
	Modules         []struct {
		Name    string
		Enabled *bool
		Input   json.RawMessage `json:"input_summary"`
	}
	Enforcement struct {
		Enabled *bool
		DryRun  *bool `json:"dry_run"`
		Preset  string
		// Older engines leave it out.
		Blocking *core.BlockingState
	}
}
type monitorAlert struct{ ID, Severity, Module, Title, Status string }
type monitorCounters struct {
	Bus     map[string]*int64
	Routing struct {
		Skipped *int64           `json:"routing_skipped"`
		Dropped *int64           `json:"events_dropped"`
		Errors  map[string]int64 `json:"module_errors"`
	}
}
type monitorState struct {
	newest  string
	last    time.Time
	reports reportWindow
	flow    monitorFlow
}
type monitorFrame struct {
	added                       int
	gap                         bool
	status                      monitorStatus
	at, last                    time.Time
	failure                     string
	issues                      []string
	elapsed                     time.Duration
	metrics                     monitorCounters
	alerts                      []monitorAlert
	approvals                   string
	trend, rate, queue, details string
}

type monitorFlow struct {
	epoch, published int64
	at               time.Time
	rates            []float64
}

// Use the monotonic interval between completed metrics reads. Never bridge
// missing samples, counter resets, or bus replacement.
func (f *monitorFlow) observe(bus map[string]*int64, now time.Time) (string, string) {
	epoch := bus["bus_epoch_ms"]
	if epoch == nil {
		epoch = bus["observer_reports_epoch_ms"]
	}
	count := bus["events_published"]
	if epoch == nil || *epoch <= 0 || count == nil || *count < 0 {
		*f = monitorFlow{}
		return "unknown", ""
	}
	previous := *f
	*f = monitorFlow{epoch: *epoch, published: *count, at: now}
	if previous.at.IsZero() {
		return "sampling", ""
	}
	if previous.epoch != *epoch || previous.published > *count || !now.After(previous.at) {
		return "reset", ""
	}
	rate := float64(*count-previous.published) / now.Sub(previous.at).Seconds()
	f.rates = append(previous.rates, rate)
	if len(f.rates) > 24 {
		f.rates = f.rates[len(f.rates)-24:]
	}
	peak := 0.0
	for _, v := range f.rates {
		peak = max(peak, v)
	}
	const glyphs = " .:-=+*#@"
	var graph strings.Builder
	for _, v := range f.rates {
		index := 0
		if v > 0 {
			index = 1 + int(v/peak*float64(len(glyphs)-2))
		}
		graph.WriteByte(glyphs[index])
	}
	return fmt.Sprintf("%.1f/s", rate), fmt.Sprintf("[%-24s] peak %.1f/s", graph.String(), peak)
}

// A retained page is not a cursor. Only count the prefix ahead of a
// previously observed anchor. A non-overlapping window has unknown change.
func (s *monitorState) trackPage(f *monitorFrame) {
	anchor := s.newest
	s.newest = ""
	if len(f.alerts) == 0 || s.flow.epoch <= 0 {
		return
	}
	s.newest = f.alerts[0].ID
	if anchor == "" || f.rate == "reset" || f.rate == "sampling" {
		return
	}
	for i, alert := range f.alerts {
		if alert.ID == anchor {
			f.added = i
			return
		}
	}
	f.gap = true
}

func pollMonitor(parent context.Context, read monitorRead, full bool, state *monitorState) (f monitorFrame) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, monitorBudget)
	defer cancel()
	defer func() { f.at = time.Now(); f.elapsed = time.Since(start) }()
	raw, err := read(ctx, statusPath)
	if err != nil || json.Unmarshal(raw, &f.status) != nil || f.status.Status == "" {
		f.failure = "invalid status"
		if err != nil {
			f.failure = err.Error()
		}
		f.last = state.last
		*state = monitorState{last: state.last}
		return
	}
	state.last = time.Now()
	if f.status.Connected == nil || f.status.Retained == nil || *f.status.Retained < 0 || f.status.mode() == "unknown" || f.status.moduleCount() == "unknown" {
		f.issues = append(f.issues, "status incomplete")
	}
	type result struct {
		path string
		data []byte
		err  error
		at   time.Time
	}
	paths := []string{metricsPath, alertsPath}
	f.approvals = "unknown"
	if enabled := f.status.Enforcement.Enabled; enabled != nil && *enabled {
		paths = append(paths, approvalPath)
	} else if enabled != nil {
		f.approvals = "off"
	}
	ch := make(chan result, len(paths))
	for _, path := range paths {
		go func() {
			b, e := read(ctx, path)
			ch <- result{path, b, e, time.Now()}
		}()
	}
	responses := make(map[string]result, len(paths))
	for range paths {
		r := <-ch
		responses[r.path] = r
	}
	issue := func(label string, r result) {
		reason := "incomplete"
		if r.err != nil {
			reason = r.err.Error()
		}
		f.issues = append(f.issues, label+" "+reason)
	}
	metrics := responses[metricsPath]
	if metrics.err != nil || json.Unmarshal(metrics.data, &f.metrics) != nil {
		f.metrics = monitorCounters{}
		metrics.data = nil
	}
	bus := f.metrics.Bus
	if displayCount(bus["events_published"]) == "unknown" || displayCount(bus["events_failed"]) == "unknown" ||
		displayCount(f.metrics.Routing.Skipped) == "unknown" {
		issue("metrics", metrics)
		state.flow = monitorFlow{}
		f.rate = "unknown"
	} else {
		f.rate, f.trend = state.flow.observe(bus, metrics.at)
	}
	f.queue = strings.ReplaceAll(state.reports.summary(metrics.data), "\u2022", "|")
	var page struct {
		Alerts []monitorAlert
		Total  *int
	}
	a := responses[alertsPath]
	if a.err != nil || json.Unmarshal(a.data, &page) != nil || page.Alerts == nil || page.Total == nil || *page.Total != len(page.Alerts) || len(page.Alerts) > 10 {
		issue("alerts", a)
	} else {
		f.alerts = page.Alerts
		seen := make(map[string]bool, len(f.alerts))
		for _, a := range f.alerts {
			if a.ID == "" || seen[a.ID] || a.Severity == "" || a.Status == "" {
				f.alerts = nil
				issue("alerts", result{})
				break
			}
			seen[a.ID] = true
		}
	}
	state.trackPage(&f)
	if r, ok := responses[approvalPath]; ok {
		var gate struct {
			Enabled *bool
			Pending *int64 `json:"pending_count"`
		}
		if r.err != nil || json.Unmarshal(r.data, &gate) != nil || gate.Enabled == nil {
			issue("approvals", r)
		} else if !*gate.Enabled {
			f.approvals = "off"
		} else {
			f.approvals = displayCount(gate.Pending)
			if f.approvals == "unknown" {
				issue("approvals", r)
			}
		}
	}
	if full {
		var out strings.Builder
		fetch := func(path string) ([]byte, error) {
			if r, ok := responses[path]; ok {
				return r.data, r.err
			}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("deadline reached")
			}
			body, e := read(ctx, path)
			if e != nil {
				issue(strings.TrimPrefix(strings.Split(path, "?")[0], "/api/v1/"), result{err: e})
			}
			return body, e
		}
		renderDashboardDetails(&out, f.status, fetch)
		if ctx.Err() != nil {
			f.issues = append(f.issues, "extended report timed out")
		}
		f.details = out.String()
	}
	return
}
