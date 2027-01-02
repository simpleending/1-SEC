package core

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type liveTestModule struct{ evidence map[string]any }

func (liveTestModule) Name() string                     { return "live_test" }
func (liveTestModule) Description() string              { return "" }
func (liveTestModule) EventTypes() []string             { return nil }
func (liveTestModule) Stop() error                      { return nil }
func (liveTestModule) HandleEvent(*SecurityEvent) error { return nil }
func (liveTestModule) Start(context.Context, *EventBus, *AlertPipeline, *Config) error {
	return nil
}
func (m liveTestModule) Evidence() map[string]any { return m.evidence }

const liveSecret = "sk-live-fixture-0123456789"

func liveTestEngine(t *testing.T) *Engine {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Server.APIKeys = []string{liveSecret}
	cfg.Modules["live_test"] = ModuleConfig{Enabled: true}
	e := &Engine{Config: cfg, Registry: NewModuleRegistry(zerolog.Nop()), Pipeline: NewAlertPipeline(zerolog.Nop(), 200),
		Logger: zerolog.Nop(), logBuffer: NewLogRingBuffer(200)}
	many := map[string]any{"note": "key " + liveSecret + "\x1b[2J" + strings.Repeat("x", 500)}
	for i := range liveChecks + 20 {
		many[strings.Repeat("a", i+1)] = i
	}
	if err := e.Registry.Register(liveTestModule{many}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.logBuffer.Write([]byte(`{"level":"info","component":"api","module":"live_test","source_ip":"203.0.113.9","message":"used ` + liveSecret + `"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	e.Pipeline.Process(&Alert{ID: "a1", Module: "live_test", Type: "t", Severity: SeverityHigh, Title: "saw " + liveSecret, Description: "private description"})
	return e
}

func TestLiveViewIsBoundedAndHidesSecrets(t *testing.T) {
	e := liveTestEngine(t)
	e.SetLiveParts(func() map[string]any { return map[string]any{"collectors": map[string]any{"running": true}} })
	view := e.LiveView(true)
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{liveSecret, "private description", "203.0.113.9", `\u001b`} {
		if strings.Contains(string(raw), leaked) {
			t.Errorf("live view contains %q", leaked)
		}
	}
	if len(view.Modules) != 1 || len(view.Modules[0].Checks) != liveChecks || !view.Modules[0].Clipped {
		t.Fatalf("module checks are not bounded: %+v", view.Modules)
	}
	for _, check := range view.Modules[0].Checks {
		if n := len([]rune(check.Value)); n > liveText {
			t.Errorf("value has %d characters", n)
		}
	}
	if len(view.Alerts) != 1 || len(view.Log) != 1 {
		t.Fatalf("alerts %d, log %d", len(view.Alerts), len(view.Log))
	}
	if got := view.Log[0]; got.Level != "info" || got.Component != "api" || !strings.HasPrefix(got.Message, "used ") || !strings.HasSuffix(got.Message, " (live_test)") {
		t.Errorf("log line %+v", got)
	}
	found := false
	for _, part := range view.Parts {
		found = found || part.Name == "collectors" && part.Checks[0] == LiveCheck{"running", "yes"}
	}
	if !found {
		t.Error("added part is missing")
	}
	if hidden := e.LiveView(false); hidden.LogShared || len(hidden.Log) != 0 {
		t.Error("log included without permission")
	}
}

func TestLiveChecksAreReadable(t *testing.T) {
	type report struct {
		NotSeen    int
		StaleAfter time.Duration
		Newest     time.Time
	}
	got, clipped := liveCheckList(map[string]any{"segment_coverage": report{3, 2 * time.Hour, time.Time{}},
		"cbom": map[string]any{"Configured": false, "Unsupported": 0}}, nil)
	want := []LiveCheck{{"cbom", "not set up"}, {"segment coverage / newest", "never"}, {"segment coverage / not seen", "3"}, {"segment coverage / stale after", "2h0m0s"}}
	if clipped || !slices.Equal(got, want) {
		t.Fatalf("got %+v", got)
	}
	if off, _ := liveCheckList(map[string]any{"enabled": false}, nil); !slices.Equal(off, []LiveCheck{{"state", "not set up"}}) {
		t.Fatalf("got %+v", off)
	}
}

func TestLiveViewIsSentOnlyAsConfigured(t *testing.T) {
	var got LiveView
	answer := `{"watched":true}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/live" || r.Header.Get("Authorization") != "Bearer device" {
			t.Errorf("request %s", r.URL.Path)
		}
		got = LiveView{}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		io.WriteString(w, answer)
	}))
	defer server.Close()
	e := liveTestEngine(t)
	e.Config.Cloud = CloudConfig{APIURL: server.URL, APIKey: "device", InstanceID: "i-1", ShareLiveView: true}
	cr := &CloudReporter{cfg: e.Config, engine: e, logger: zerolog.Nop(), ctx: t.Context()}
	if watched, err := cr.sendLiveView(); err != nil || !watched {
		t.Fatalf("watched %v, err %v", watched, err)
	}
	if got.InstanceID != "i-1" || got.LogShared || len(got.Log) != 0 {
		t.Fatalf("sent %+v", got)
	}
	e.Config.Cloud.ShareLiveLog = true
	answer = `{"watched":false}`
	if watched, err := cr.sendLiveView(); err != nil || watched || !got.LogShared || len(got.Log) != 1 {
		t.Fatalf("watched %v, err %v, log %d", watched, err, len(got.Log))
	}
	answer = "not json"
	if _, err := cr.sendLiveView(); err == nil {
		t.Error("an unreadable answer was accepted")
	}
}

func TestLiveViewSharingNeedsEnrollment(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Cloud.ShareLiveView || cfg.Cloud.ShareLiveLog {
		t.Fatal("sharing must be off by default")
	}
	cfg.Cloud.ShareLiveLog = true
	if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, "\n"), "share_live_log requires") {
		t.Error(errs)
	}
	cfg.Cloud.ShareLiveView = true
	if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, "\n"), "requires the enrolled") {
		t.Error(errs)
	}
	cfg.Cloud.InstanceID = "i-1"
	if _, errs := cfg.Validate(); strings.Contains(strings.Join(errs, "\n"), "share_live") {
		t.Error(errs)
	}
}
