package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const healthyMonitorStatus = `{"status":"running","version":"fixture","bus_connected":true,"uptime_secs":125,"alerts_total":317,"enforcement":{"enabled":true,"dry_run":true,"preset":"strict"},"modules":[{"name":"inventory","enabled":true},{"name":"sample","enabled":false}],"rust_engine":"disabled"}`
const healthyMonitorMetrics = `{"bus":{"bus_epoch_ms":70,"events_published":242,"events_failed":3,"delivery_errors":1,"messages_terminated":2,"observer_reports_available":0,"observer_reports_rejected":0},"routing":{"events_dropped":5,"routing_skipped":11}}`
const healthyMonitorPage = `{"total":2,"alerts":[{"id":"current","severity":"HIGH","status":"OPEN","module":"inventory","title":"Scheduled maintenance"},{"id":"previous","severity":"LOW","status":"RESOLVED","module":"inventory","title":"Completed update"}]}`

func monitorFixture(_ context.Context, path string) ([]byte, error) {
	switch path {
	case statusPath:
		return []byte(healthyMonitorStatus), nil
	case metricsPath:
		return []byte(healthyMonitorMetrics), nil
	case alertsPath:
		return []byte(healthyMonitorPage), nil
	case approvalPath:
		return []byte(`{"enabled":true,"pending_count":1}`), nil
	default:
		return []byte(`{"enabled":false}`), nil
	}
}

func TestMonitorSampleAccuracyAndWidths(t *testing.T) {
	state := monitorState{}
	f := pollMonitor(t.Context(), monitorFixture, false, &state)
	if len(f.issues) > 0 || f.failure != "" {
		t.Fatal(f.issues, f.failure)
	}
	f.at = time.Date(2026, 12, 20, 4, 12, 0, 0, time.UTC)
	f.elapsed = 42 * time.Millisecond
	plain := f.render(80, 24, monitorOptions{once: true})
	t.Log("\n" + plain)
	for _, text := range []string{"DRY RUN", "317 retained", "1 high/critical in latest 2", "1/2 modules enabled", "Receipt errors 1", "terminated 2", "Approval queue   1", "sampling", "Scheduled maintenance"} {
		if !strings.Contains(plain, text) {
			t.Errorf("missing %q", text)
		}
	}
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "2 total") {
		t.Fatal("unexpected cursor or page total")
	}
	f.alerts[0].Title = "Maintenance \ncontinued \t" + strings.Repeat("\u754c", 40)
	for _, size := range [][2]int{{1, 1}, {25, 8}, {33, 9}, {40, 15}, {61, 20}, {80, 24}, {120, 32}} {
		raw := f.render(size[0], size[1], monitorOptions{terminal: true, color: true, interval: time.Second})
		clean := strings.NewReplacer("\x1b[H", "", "\x1b[K", "", "\x1b[J", "").Replace(monitorSGR.ReplaceAllString(raw, ""))
		lines := strings.Split(clean, "\r\n")
		if len(lines) >= size[1] && size[1] > 1 {
			t.Fatalf("height %v", size)
		}
		for _, line := range lines {
			width := 0
			for _, c := range line {
				width++
				if c > 126 {
					width++
				}
			}
			if !utf8.ValidString(line) || width >= size[0] || strings.ContainsAny(line, "\t\n\x1b") {
				t.Fatalf("%v invalid row %q", size, line)
			}
		}
	}
}

func TestMonitorRateUsesElapsedTimeAndResets(t *testing.T) {
	var f monitorFlow
	start := time.Now()
	epoch, n := int64(64), int64(9007199254740993)
	bus := map[string]*int64{"bus_epoch_ms": &epoch, "events_published": &n}
	check := func(step int, want string) {
		t.Helper()
		if got, _ := f.observe(bus, start.Add(time.Duration(step)*time.Second)); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	check(0, "sampling")
	n += 11
	check(2, "5.5/s")
	check(3, "0.0/s")
	n--
	check(4, "reset")
	epoch++
	n += 99
	check(5, "reset")
	delete(bus, "bus_epoch_ms")
	check(6, "unknown")
	bus["observer_reports_epoch_ms"] = &epoch
	check(7, "sampling")
	for i := 8; i <= 40; i++ {
		n += 4
		check(i, "4.0/s")
	}
	if len(f.rates) != 24 {
		t.Fatal("unbounded graph")
	}
}

func TestMonitorPartialSamplesAndRecovery(t *testing.T) {
	var state monitorState
	poll := func(path, replace string) monitorFrame {
		// In-memory reads can finish within the same clock tick on Windows.
		if !state.flow.at.IsZero() {
			state.flow.at = time.Now().Add(-3 * time.Second)
		}
		return pollMonitor(t.Context(), func(ctx context.Context, p string) ([]byte, error) {
			if p == path {
				return []byte(replace), nil
			}
			return monitorFixture(ctx, p)
		}, false, &state)
	}
	poll("", "")
	f := poll(alertsPath, strings.NewReplacer("previous", "current", "current", "latest").Replace(healthyMonitorPage))
	if f.added != 1 || f.gap {
		t.Fatalf("expected a single new item, got %d (rate %s, gap %v, reads %v)", f.added, f.rate, f.gap, f.issues)
	}
	if f = poll("", ""); !f.gap || f.added != 0 {
		t.Fatal("page discontinuity counted as new")
	}
	f = poll(metricsPath, `{"bus":{"events_published":7}}`)
	if f.rate != "unknown" || len(f.issues) == 0 || f.metrics.Routing.Dropped != nil {
		t.Fatal("partial reading treated as complete")
	}
	if f = poll("", ""); f.rate != "sampling" {
		t.Fatal("rate crossed an incomplete reading")
	}
	f = poll(alertsPath, `{"total":0}`)
	if f.alerts != nil || !strings.Contains(f.render(80, 22, monitorOptions{}), "page unavailable") {
		t.Fatal("missing page treated as empty")
	}
	f = poll(statusPath, "{}")
	if f.failure == "" || !strings.Contains(f.render(80, 22, monitorOptions{}), "STALE") {
		t.Fatal("outage should invalidate the snapshot")
	}
	if f = poll("", ""); f.rate != "sampling" || f.gap || f.added != 0 {
		t.Fatal("new baseline required")
	}
	f = poll(alertsPath, `{"alerts":[],"total":0}`)
	if f.alerts == nil || strings.Contains(f.render(80, 22, monitorOptions{}), "all clear") {
		t.Fatal("empty page is not proof of safety")
	}
	f = poll(approvalPath, `{"enabled":true}`)
	if f.approvals != "unknown" || len(f.issues) != 1 {
		t.Fatal("missing queue read as zero")
	}
}

func TestMonitorReadsOnlyFourPathsAndReusesSamples(t *testing.T) {
	for _, full := range []bool{false, true} {
		var mu sync.Mutex
		calls := map[string]int{}
		read := func(ctx context.Context, path string) ([]byte, error) {
			mu.Lock()
			calls[path]++
			mu.Unlock()
			return monitorFixture(ctx, path)
		}
		f := pollMonitor(t.Context(), read, full, &monitorState{})
		if f.failure != "" || len(f.issues) > 0 {
			t.Fatal(f.failure, f.issues)
		}
		for _, p := range []string{statusPath, alertsPath, approvalPath, metricsPath} {
			if calls[p] != 1 {
				t.Fatalf("unexpected calls %v", calls)
			}
		}
		if strings.Contains(f.details, "no correlated threats") || strings.Contains(f.details, "0 chains") {
			t.Fatal("missing correlator fields read as zero")
		}
		if !full && len(calls) != 4 || full && !strings.Contains(f.details, "METRICS") {
			t.Fatal("unexpected scope")
		}
	}
}

func TestMonitorCancellationRestoresCursor(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reached := make(chan string, 3)
	read := func(ctx context.Context, p string) ([]byte, error) {
		if p == statusPath {
			return monitorFixture(ctx, p)
		}
		reached <- p
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- watchMonitor(ctx, &out, read, monitorOptions{terminal: true, interval: time.Second}) }()
	timeout := time.After(2 * time.Second)
	for range 3 {
		select {
		case <-reached:
		case <-timeout:
			t.Fatal("secondary reads did not overlap")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil || !strings.HasSuffix(out.String(), "\x1b[?25h\n") || strings.Contains(out.String(), "PARTIAL") {
			t.Fatal("did not close cleanly")
		}
	case <-timeout:
		t.Fatal("did not cancel active read")
	}
}

func TestMonitorHTTPAndSingleSnapshot(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Cache-Control") != "no-cache" {
			t.Error("unexpected request")
		}
		b, _ := monitorFixture(r.Context(), r.URL.RequestURI())
		_, _ = w.Write(b)
	}))
	defer server.Close()
	var out bytes.Buffer
	if err := watchMonitor(t.Context(), &out, monitorReader(server.URL, ""), monitorOptions{once: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "317 retained") || strings.Contains(out.String(), "\x1b") {
		t.Fatal("snapshot format")
	}
	server.Close()
	out.Reset()
	if err := watchMonitor(t.Context(), &out, monitorReader(server.URL, ""), monitorOptions{once: true}); err == nil || !strings.Contains(out.String(), "STATUS UNAVAILABLE") {
		t.Fatal("missing status suppressed")
	}
}

func TestMonitorSingleErrorStopsBeforeMoreReads(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	err := watchMonitor(t.Context(), &out, func(context.Context, string) ([]byte, error) { calls++; return nil, errors.New("HTTP 403") }, monitorOptions{once: true})
	if err == nil || calls != 1 || !strings.Contains(out.String(), "HTTP 403") {
		t.Fatal("status must gate extra reads")
	}
}

func TestMonitorBanner(t *testing.T) {
	plain := renderTerminalBanner(80, false)
	t.Log(plain)
	if !strings.Contains(plain, "1-SEC") || !strings.Contains(plain, "<>") {
		t.Fatal("missing identity")
	}
	for _, w := range []int{1, 30, 64, 65, 75, 120} {
		visible := monitorSGR.ReplaceAllString(renderTerminalBanner(w, true), "")
		if visible != renderTerminalBanner(w, false) {
			t.Fatal("changed layout")
		}
		for _, line := range strings.Split(visible, "\n") {
			if len(line) >= w {
				t.Fatalf("%d %q", w, line)
			}
			for _, r := range line {
				if r < 32 || r > 126 {
					t.Fatal("non-ASCII banner")
				}
			}
		}
	}
}

func BenchmarkMonitorOverview(b *testing.B) {
	frame := pollMonitor(b.Context(), monitorFixture, false, &monitorState{})
	b.ReportAllocs()
	for b.Loop() {
		fmt.Fprint(io.Discard, frame.render(80, 24, monitorOptions{terminal: true, interval: time.Second}))
	}
}

func TestMonitorSeparatesLossFromRoutingAndOpenAlerts(t *testing.T) {
	read := func(ctx context.Context, path string) ([]byte, error) {
		b, e := monitorFixture(ctx, path)
		s := string(b)
		if path == metricsPath {
			s = strings.Replace(s, "\"events_dropped\":5", "\"events_dropped\":0,\"module_errors\":{\"inventory\":3}", 1)
		}
		if path == alertsPath {
			s = strings.Replace(s, "\"OPEN\"", "\"RESOLVED\"", 1)
		}
		return []byte(s), e
	}
	frame := pollMonitor(t.Context(), read, true, &monitorState{})
	output := frame.render(90, 24, monitorOptions{once: true, full: true})
	for _, text := range []string{"unmatched 11", "drops unknown", "dropped:unknown", "Module errors   inventory:3", "0 high/critical in latest 2"} {
		if !strings.Contains(output, text) {
			t.Fatalf("missing %q", text)
		}
	}
}

func TestMonitorNamesSeriousAlertsBehindAFlood(t *testing.T) {
	var f monitorFrame
	f.at, f.alerts = time.Now(), []monitorAlert{}
	show := func(open string) string {
		f.status = monitorStatus{}
		if err := json.Unmarshal([]byte(strings.Replace(healthyMonitorStatus, `"alerts_total":317`, `"alerts_total":317`+open, 1)), &f.status); err != nil {
			t.Fatal(err)
		}
		return f.render(80, 0, monitorOptions{once: true})
	}
	if got := show(`,"alerts_open":{"CRITICAL":1,"HIGH":9000,"LOW":4}`); !strings.Contains(got, "Open in all alerts   1 critical, 9000 high") {
		t.Error(got)
	}
	for _, open := range []string{"", `,"alerts_open":{"CRITICAL":0,"HIGH":0}`} {
		if got := show(open); strings.Contains(got, "Open in all") {
			t.Error(got)
		}
	}
}
