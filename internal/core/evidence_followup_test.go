package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type exitStatus int

func (e exitStatus) Error() string { return "exit status" }
func (e exitStatus) ExitCode() int { return int(e) }

// firewallModel keeps a rule set, so a later query sees what a change really did.
type firewallModel struct {
	rules   map[string]bool
	ignores bool // accepts "add" but installs nothing
	broken  bool // queries fail for another reason
}

func (f *firewallModel) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	ip := args[1] + args[3]
	switch args[0] {
	case "-I":
		f.rules[ip] = !f.ignores
	case "-D":
		if !f.rules[ip] {
			return nil, exitStatus(1)
		}
		delete(f.rules, ip)
	case "-C":
		if f.broken {
			return nil, exitStatus(4)
		}
		if !f.rules[ip] {
			return nil, exitStatus(1)
		}
	}
	return nil, nil
}

func TestBlockIsReadBackFromTheFirewall(t *testing.T) {
	for name, tc := range map[string]struct {
		fw      firewallModel
		effect  string
		wantErr bool
	}{
		"present":   {firewallModel{}, EffectRulePresent, false},
		"missing":   {firewallModel{ignores: true}, EffectRuleMissing, true},
		"unchecked": {firewallModel{broken: true}, EffectUnchecked, false},
	} {
		t.Run(name, func(t *testing.T) {
			tc.fw.rules = map[string]bool{}
			e := &BlockIPExecutor{goos: "linux", run: tc.fw.run}
			var effect string
			ctx := context.WithValue(context.Background(), blockEffectKey{}, &effect)
			_, _, err := e.Execute(ctx, testAlertWithIP("auth_fortress", "198.51.100.7", SeverityCritical),
				ResponseRule{Action: ActionBlockIP, Params: map[string]string{"duration": "1h"}}, zerolog.Nop())
			if effect != tc.effect || (err != nil) != tc.wantErr {
				t.Fatalf("effect %q err %v, want %q and error=%v", effect, err, tc.effect, tc.wantErr)
			}
		})
	}
}

func TestRollbackClearsTheSavedExpiry(t *testing.T) {
	fw := &firewallModel{rules: map[string]bool{}}
	state := filepath.Join(t.TempDir(), "blocks.json")
	e := &BlockIPExecutor{goos: "linux", run: fw.run}
	e.ledger = newBlockLedger(state, zerolog.Nop(), func(ip string) error { return removeBlock("linux", fw.run, ip, zerolog.Nop()) })
	t.Cleanup(e.ledger.close)
	if err := block(t, e, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	if err := e.release("198.51.100.7", zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if e.effect("198.51.100.7") != EffectRuleMissing || e.ledger.has("198.51.100.7") {
		t.Fatal("rolled-back block is still tracked or present")
	}
	// A rule the operator adds later must survive the next start.
	if data, _ := os.ReadFile(state); strings.Contains(string(data), "198.51.100.7") {
		t.Fatalf("saved expiry still names the address: %s", data)
	}
}

type scriptedModule struct {
	name  string
	hold  chan struct{}
	fails atomic.Bool
}

func (m *scriptedModule) Name() string                                                    { return m.name }
func (m *scriptedModule) Description() string                                             { return "" }
func (m *scriptedModule) Start(context.Context, *EventBus, *AlertPipeline, *Config) error { return nil }
func (m *scriptedModule) Stop() error                                                     { return nil }
func (m *scriptedModule) EventTypes() []string                                            { return []string{m.name} }
func (m *scriptedModule) HandleEvent(*SecurityEvent) error {
	if m.hold != nil {
		<-m.hold
	}
	if m.fails.Load() {
		return errors.New("broken")
	}
	return nil
}

func TestModuleActivityStates(t *testing.T) {
	r := NewModuleRegistry(zerolog.Nop())
	quiet, busy, off := &scriptedModule{name: "quiet"}, &scriptedModule{name: "busy"}, &scriptedModule{name: "off"}
	slow := &scriptedModule{name: "slow", hold: make(chan struct{})}
	cfg := &Config{Modules: map[string]ModuleConfig{"off": {Enabled: false}}}
	for _, m := range []*scriptedModule{quiet, busy, off, slow} {
		if err := r.Register(m); err != nil {
			t.Fatal(err)
		}
		if m != off {
			cfg.Modules[m.name] = ModuleConfig{Enabled: true}
		}
	}
	if err := r.StartAll(context.Background(), nil, nil, cfg); err != nil {
		t.Fatal(err)
	}
	route := func(kind string) { r.RouteEvent(NewSecurityEvent("test", kind, SeverityInfo, ""), zerolog.Nop()) }
	state := func(name, want string) {
		t.Helper()
		if got := r.Activity(name).State; got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	state("quiet", "quiet")
	state("off", "not_running")
	route("busy")
	state("busy", "working")
	busy.fails.Store(true)
	route("busy")
	state("busy", "failing")

	done := make(chan struct{})
	go func() { route("slow"); close(done) }()
	for r.Activity("slow").InFlight == 0 {
		time.Sleep(time.Millisecond)
	}
	if got := r.activity.report("slow", true, time.Now().Add(moduleStuckAfter+time.Second)).State; got != "stuck" {
		t.Errorf("module holding an event for too long is %s", got)
	}
	close(slow.hold)
	<-done
	state("slow", "working")
}

func correlated(t *testing.T, alerts ...*Alert) []*Alert {
	t.Helper()
	p := NewAlertPipeline(zerolog.Nop(), 50)
	tc := NewThreatCorrelator(zerolog.Nop(), p, nil)
	for _, a := range alerts {
		tc.Ingest(a)
	}
	return p.GetAlerts(SeverityInfo, 50)
}

func observed(module, ip string, details map[string]any) *Alert {
	parent := NewSecurityEvent("collector", "x", SeverityInfo, "")
	parent.Details = details
	parent.SourceIP = ip
	event := NewDerivedEvent(parent, module, "finding", SeverityHigh, "")
	event.SourceIP = ip
	return NewAlert(event, "t", "d")
}

func TestIncidentsLinkByUserSessionAndHost(t *testing.T) {
	d := func(kv ...string) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	// Same user from two addresses: an address-only correlator misses this.
	got := correlated(t, observed("auth_fortress", "192.0.2.1", d("user_id", "u-1")), observed("network_guardian", "192.0.2.2", d("user_id", "u-1")))
	if len(got) != 1 || got[0].Metadata["linked_by"] != "user" || got[0].Metadata["source_ip"] != nil || !got[0].ObservationOnly {
		t.Fatalf("user link: %+v", got)
	}
	// A session value can act as a credential and must not be shown.
	got = correlated(t, observed("auth_fortress", "", d("session_id", "s3cr3t-sid")), observed("network_guardian", "", d("session_id", "s3cr3t-sid")))
	if data, _ := json.Marshal(got); len(got) != 1 || strings.Contains(string(data), "s3cr3t-sid") {
		t.Fatalf("session link: %s", data)
	}
	// One chain, linked by address and user, is one alert.
	got = correlated(t, observed("auth_fortress", "192.0.2.1", d("user_id", "u-1")), observed("network_guardian", "192.0.2.1", d("user_id", "u-1")))
	if len(got) != 1 || got[0].Metadata["source_ip"] != "192.0.2.1" {
		t.Fatalf("duplicate or wrong link: %+v", got)
	}
	// The same login name on two hosts is not one person.
	if got = correlated(t, observed("auth_fortress", "", d("username", "admin", "host_id", "a")), observed("network_guardian", "", d("username", "admin", "host_id", "b"))); len(got) != 0 {
		t.Fatalf("joined two hosts by login name: %+v", got)
	}
	// A shared host name links only steps that must happen on one machine.
	if got = correlated(t, observed("auth_fortress", "", d("host_id", "web")), observed("network_guardian", "", d("host_id", "web"))); len(got) != 0 {
		t.Fatalf("host alone linked unrelated work: %+v", got)
	}
	if got = correlated(t, observed("injection_shield", "", d("host_id", "web")), observed("runtime_watcher", "", d("host_id", "web"))); len(got) != 1 || got[0].Metadata["linked_by"] != "host" {
		t.Fatalf("host-bound chain missed: %+v", got)
	}
}

func TestAlertReviewsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	j, err := OpenAlertReviews(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []AlertReview{{AlertID: "a", Verdict: "ACKNOWLEDGED", Reviewer: "ann"}, {AlertID: "a", Verdict: "FALSE_POSITIVE", Note: "backup job", Reviewer: "bo"}} {
		if err := j.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Add(AlertReview{AlertID: "a", Note: "x\x1b[2J"}); !errors.Is(err, ErrReviewNote) {
		t.Fatalf("control characters accepted: %v", err)
	}
	path := filepath.Join(dir, "alert-reviews.jsonl")
	good, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(good, `{"alert_id":"a","ver`...), 0o600); err != nil {
		t.Fatal(err)
	}
	if j, err = OpenAlertReviews(dir); err != nil {
		t.Fatalf("interrupted last write: %v", err)
	}
	got := j.For("a")
	if len(got) != 2 || got[1].Reviewer != "bo" || got[1].Note != "backup job" || got[1].At.IsZero() {
		t.Fatalf("reviews after restart: %+v", got)
	}
	if err := os.WriteFile(path, append([]byte("garbage\n"), good...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAlertReviews(dir); err == nil {
		t.Fatal("damaged history opened as if complete")
	}
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(90 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out: " + what)
		}
	}
}

func TestStoredWebhooksSurviveRestartAndKeepReceipts(t *testing.T) {
	var up atomic.Bool
	// A request cancelled at stop can still arrive, so count IDs, not requests.
	var got sync.Map
	count := func() (n int) { got.Range(func(_, _ any) bool { n++; return true }); return }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		times, _ := got.LoadOrStore(r.Header.Get("X-1SEC-Delivery-ID"), new(atomic.Int64))
		times.(*atomic.Int64).Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	dir := t.TempDir()
	open := func() *WebhookDispatcher {
		d := NewWebhookDispatcher(zerolog.Nop(), WebhookRetryConfig{MaxRetries: 100, InitialBackoff: time.Hour, MaxBackoff: time.Hour,
			QueueSize: 4, Workers: 2, CircuitBreaker: 1000, client: server.Client()})
		if err := d.storeIn(dir); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := open()
	for range 3 {
		d.Enqueue(server.URL+"/hook?token=s3cr3t", map[string]any{"title": "x"}, nil)
	}
	d.Stop() // while the endpoint is down

	up.Store(true)
	d = open()
	waitUntil(t, "backlog delivery", func() bool { return len(d.Receipts()) == 3 })
	d.Stop()
	if count() != 3 {
		t.Fatalf("receiver got %d different deliveries, want 3", count())
	}
	requests := func() (n int64) {
		got.Range(func(_, v any) bool { n += v.(*atomic.Int64).Load(); return true })
		return
	}
	before := requests()
	receipts, _ := os.ReadFile(filepath.Join(dir, "receipts.jsonl"))
	if strings.Contains(string(receipts), "s3cr3t") || !strings.Contains(string(receipts), `"http_status":202`) {
		t.Fatalf("receipts: %s", receipts)
	}
	d = open()
	defer d.Stop()
	if len(d.Receipts()) != 3 || len(d.GetDeadLetters(0)) != 0 {
		t.Fatal("receipts were not kept")
	}
	time.Sleep(50 * time.Millisecond)
	if requests() != before {
		t.Fatal("a delivered webhook was sent again")
	}
}

func TestRefusedWebhookStaysForRetryAfterRestart(t *testing.T) {
	status := atomic.Int64{}
	status.Store(http.StatusForbidden)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(status.Load())) }))
	defer server.Close()
	dir := t.TempDir()
	cfg := WebhookRetryConfig{QueueSize: 4, Workers: 1, CircuitBreaker: 100, client: server.Client()}
	d := NewWebhookDispatcher(zerolog.Nop(), cfg)
	if err := d.storeIn(dir); err != nil {
		t.Fatal(err)
	}
	id := d.Enqueue(server.URL, map[string]any{}, nil)
	waitUntil(t, "dead letter", func() bool { return len(d.GetDeadLetters(0)) == 1 })
	d.Stop()

	status.Store(http.StatusOK)
	d = NewWebhookDispatcher(zerolog.Nop(), cfg)
	defer d.Stop()
	if err := d.storeIn(dir); err != nil {
		t.Fatal(err)
	}
	if !d.RetryDeadLetter(id) {
		t.Fatal("failed delivery was lost at restart")
	}
	waitUntil(t, "retry", func() bool { return len(d.Receipts()) == 1 })
	for _, kind := range []string{"pending", "dead"} {
		// The receipt is visible just before its file is removed.
		waitUntil(t, kind+" folder to empty", func() bool {
			left, err := os.ReadDir(filepath.Join(dir, kind))
			return err == nil && len(left) == 0
		})
	}
}
