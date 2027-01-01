package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestUncleanStopIsReported(t *testing.T) {
	dir := t.TempDir()
	start := func(now time.Time, boot string) (*Engine, []*Alert) {
		cfg := DefaultConfig()
		cfg.Bus.DataDir = dir
		e := &Engine{Config: cfg, Pipeline: NewAlertPipeline(zerolog.Nop(), 100), Logger: zerolog.Nop()}
		e.beginRun(now, boot)
		return e, e.Pipeline.GetAlerts(SeverityInfo, 10)
	}
	now := time.Now()
	e, alerts := start(now, "boot1")
	if len(alerts) != 0 {
		t.Fatal("the first start ever is no outage")
	}
	e.markAlive(now.Add(time.Hour))
	e.endRun()
	if e, alerts = start(now.Add(2*time.Hour), "boot1"); len(alerts) != 0 || e.UncleanStop() {
		t.Fatal("a clean stop is no outage")
	}
	e.markAlive(now.Add(3 * time.Hour)) // and then it is killed
	e, alerts = start(now.Add(5*time.Hour), "boot1")
	if len(alerts) != 1 || alerts[0].Severity != SeverityMedium || !strings.Contains(alerts[0].Description, "about 2 hours") || !e.UncleanStop() {
		t.Fatal(alerts)
	}
	for i := range 20 { // a service that crashes at each start
		if _, alerts = start(now.Add(5*time.Hour+time.Duration(i)*time.Minute), "boot1"); len(alerts) != 0 {
			t.Fatal("one alert for each crash in a row")
		}
	}
	_, alerts = start(now.Add(7*time.Hour), "boot2")
	if len(alerts) != 1 || alerts[0].Severity != SeverityLow || !strings.Contains(alerts[0].Description, "computer restarted") || !strings.Contains(alerts[0].Description, "21 times") {
		t.Fatal(alerts)
	}
	if err := os.WriteFile(e.markerPath(), []byte(`{"sta`), 0o600); err != nil { // cut off by the power loss
		t.Fatal(err)
	}
	if _, alerts = start(now.Add(9*time.Hour), ""); len(alerts) != 1 || !strings.Contains(alerts[0].Description, "unknown if the computer") {
		t.Fatal(alerts)
	}
}

func TestEngineThatNeverRanLeavesTheMarkerAlone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	first := &Engine{Config: cfg, Pipeline: NewAlertPipeline(zerolog.Nop(), 10), Logger: zerolog.Nop()}
	first.beginRun(time.Now(), "")
	second := &Engine{Config: cfg, Pipeline: NewAlertPipeline(zerolog.Nop(), 10), Logger: zerolog.Nop()}
	second.endRun() // it could not start, because the first one runs
	if _, err := os.Stat(first.markerPath()); err != nil {
		t.Fatal(err)
	}
}

func TestEngineMarksItsRun(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Bus.DataDir, cfg.Bus.Port, cfg.Alerts.EnableConsole = t.TempDir(), -1, false
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.markerPath()); err != nil {
		t.Error("a running engine is not marked")
	}
	if err := e.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.markerPath()); !os.IsNotExist(err) {
		t.Error("the mark stays after a clean stop")
	}
}

func TestAliveCall(t *testing.T) {
	bus, _, _ := historyBus(t, &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, 10)
	var calls atomic.Int32
	var status atomic.Int32
	status.Store(200)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.ContentLength > 0 || r.URL.Path != "/ping/secret-name" || r.UserAgent() != "1sec" {
			t.Error("sends more than a call", r.Method, r.URL, r.Header)
		}
		if status.Load() == 302 {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.Alerts.AliveURL = server.URL + "/ping/secret-name"
	e := &Engine{Config: cfg, Bus: bus, Logger: zerolog.Nop()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.callAlive(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for (e.AliveStatus() == nil || e.AliveStatus().LastOK == nil) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if e.AliveStatus().LastOK == nil {
		t.Fatal("no call")
	}
	if data, _ := json.Marshal(e.AliveStatus()); strings.Contains(string(data), "secret-name") {
		t.Error("the status shows the address")
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, code := range []int32{302, 404, 500} {
		status.Store(code)
		if problem := e.aliveOnce(ctx, client, cfg.Alerts.AliveURL); problem == "" || strings.Contains(problem, "secret-name") {
			t.Error(code, problem)
		}
	}
	server.Close()
	if problem := e.aliveOnce(ctx, client, cfg.Alerts.AliveURL); problem == "" || strings.Contains(problem, "secret-name") {
		t.Error(problem)
	}
	before := calls.Load()
	_ = bus.Close()
	e.Bus = nil
	if problem := e.aliveOnce(ctx, client, cfg.Alerts.AliveURL); problem == "" || calls.Load() != before {
		t.Error("says alive although it cannot take events")
	}
	if shown := RedactConfig(cfg)["alerts"].(map[string]any)["alive_url"]; shown != RedactedValue {
		t.Error("the settings show the address:", shown)
	}
}

func TestSilenceSettings(t *testing.T) {
	good := DefaultConfig()
	good.Alerts.AliveURL, good.Alerts.AliveEvery = "https://monitor.example/ping/abc?status=up", "2m"
	good.Syslog.ExpectEvery = "3d"
	if _, errs := good.Validate(); len(errs) != 0 {
		t.Fatal(errs)
	}
	for want, change := range map[string]func(*Config){
		"must use https":   func(c *Config) { c.Alerts.AliveURL = "http://monitor.example/x" },
		"an https://":      func(c *Config) { c.Alerts.AliveURL = "monitor.example" },
		"user, password":   func(c *Config) { c.Alerts.AliveURL = "https://a:b@monitor.example" },
		"alive_every":      func(c *Config) { c.Alerts.AliveEvery = "5s" },
		"unreadable_after": func(c *Config) { c.Alerts.Silence.UnreadableAfter = "soon" },
		"syslog.expect":    func(c *Config) { c.Syslog.ExpectEvery = "1s" },
		"sources[0].expect": func(c *Config) {
			c.Collectors = CollectorsConfig{Enabled: true, Sources: []CollectorConfig{{Type: "json", LogPath: "x", ExpectEvery: "never"}}}
		},
		"does not work for": func(c *Config) {
			c.Collectors = CollectorsConfig{Enabled: true, Sources: []CollectorConfig{{Type: "okta", LogPath: "x", ExpectEvery: "1h"}}}
		},
		"bus.keep.events_mb": func(c *Config) { c.Bus.Keep.EventsMB = 3 },
		"archive.keep_days":  func(c *Config) { c.Archive.KeepDays = -1 },
	} {
		c := DefaultConfig()
		change(c)
		if _, errs := c.Validate(); !strings.Contains(strings.Join(errs, "\n"), want) {
			t.Errorf("%s: %v", want, errs)
		}
	}
}
