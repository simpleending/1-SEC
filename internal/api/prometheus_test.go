package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

type promModule struct{ name string }

func (m promModule) Name() string      { return m.name }
func (promModule) Description() string { return "" }
func (promModule) Start(context.Context, *core.EventBus, *core.AlertPipeline, *core.Config) error {
	return nil
}
func (promModule) Stop() error                           { return nil }
func (promModule) HandleEvent(*core.SecurityEvent) error { return nil }
func (promModule) EventTypes() []string                  { return []string{"login_failure"} }

func scrape(engine *core.Engine, method, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1:1780"+prometheusPath, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	newTestServer(engine).server.Handler.ServeHTTP(w, req)
	return w
}

func TestPrometheusNeedsAKey(t *testing.T) {
	open := testEngine()
	open.Config.Server.APIKeys = nil
	if w := scrape(open, http.MethodGet, ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "read_only_keys") {
		t.Errorf("without keys in the settings: %d %s", w.Code, w.Body)
	}
	keyed := testEngine()
	keyed.Config.Server.ReadOnlyKeys = []string{"reader"}
	for key, want := range map[string]int{"": 401, "wrong": 403, "reader": 200, "test-key": 200} {
		if w := scrape(keyed, http.MethodGet, key); w.Code != want {
			t.Errorf("key %q: %d, want %d", key, w.Code, want)
		}
	}
	if w := scrape(keyed, http.MethodPost, "test-key"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestPrometheusText(t *testing.T) {
	engine := testEngine()
	for _, name := range []string{"auth_fortress", `odd"name`} {
		if err := engine.Registry.Register(promModule{name}); err != nil {
			t.Fatal(err)
		}
	}
	// What an attacker chooses must not become a label.
	event := core.NewSecurityEvent("198.51.100.66", "evil_type_7", core.SeverityHigh, "mallory was here")
	event.SourceIP = "198.51.100.66"
	engine.Registry.RouteEvent(event, zerolog.Nop())
	engine.Pipeline.Process(core.NewAlert(event, "title by mallory", "text"))

	w := scrape(engine, http.MethodGet, "test-key")
	body := w.Body.String()
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("%d %s", w.Code, w.Header())
	}
	for _, want := range []string{"# TYPE onesec_events_routed_total counter\n", "\nonesec_events_unmatched_total 1\n", "\nonesec_alerts_open{severity=\"high\"} 1\n", "\nonesec_alerts_open{severity=\"critical\"} 0\n",
		"\nonesec_module_running{module=\"auth_fortress\"} 0\n", `{module="odd\"name"}`, "\nonesec_blocking 0\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in\n%s", want, body)
		}
	}
	for _, secret := range []string{"198.51.100.66", "evil_type_7", "mallory"} {
		if strings.Contains(body, secret) {
			t.Errorf("%q got into the numbers", secret)
		}
	}
	line := regexp.MustCompile(`^(# (HELP|TYPE) onesec_[a-z_]+ .+|onesec_[a-z_]+(\{[a-z]+="([^"\\]|\\.)*"\})? -?\d+)$`)
	series, types := map[string]bool{}, map[string]bool{}
	for _, text := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		if !line.MatchString(text) {
			t.Errorf("Prometheus cannot read %q", text)
		}
		if !strings.HasPrefix(text, "#") {
			name := text[:strings.LastIndex(text, " ")]
			if series[name] {
				t.Errorf("%s twice", name)
			}
			series[name] = true
			if metric, _, _ := strings.Cut(name, "{"); !types[metric] {
				t.Errorf("%s has no type before it", metric)
			}
		} else if strings.HasPrefix(text, "# TYPE ") {
			types[strings.Fields(text)[2]] = true
		}
	}
	if len(series) != 18+4*2 { // four for each module
		t.Errorf("%d series", len(series))
	}
}
