package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

func reviewConfig(t *testing.T) *Config {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Bus.Port = -1
	cfg.Bus.DataDir = t.TempDir()
	cfg.Logging.Level = "error"
	cfg.RustEngine.Enabled = false
	cfg.Alerts.EnableConsole = false
	cfg.Enforcement = nil
	return cfg
}

// A store that stopped must come back without a restart of the engine.
func TestEventStoreIsRestarted(t *testing.T) {
	old := busStorageCheck
	busStorageCheck = 50 * time.Millisecond
	defer func() { busStorageCheck = old }()
	cfg := reviewConfig(t)
	b, err := NewEventBus(&cfg.Bus, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := make(chan string, 10)
	if err := b.SubscribeToAllEvents(func(e *SecurityEvent) { got <- e.Summary }); err != nil {
		t.Fatal(err)
	}
	if err := b.StorageError(); err != nil {
		t.Fatal(err)
	}
	b.server().DisableJetStream()
	if b.StorageError() == nil {
		t.Fatal("a store that takes no events reads as healthy")
	}
	eventually(t, "an event after the store came back", func() bool {
		return b.StorageError() == nil && b.PublishEvent(NewSecurityEvent("x", "login_failure", SeverityLow, "after")) == nil
	})
	select {
	case s := <-got:
		if s != "after" {
			t.Fatal(s)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the subscription did not survive the restart")
	}
}

func TestEngineConsumerIsUpdated(t *testing.T) {
	cfg := reviewConfig(t)
	b, err := NewEventBus(&cfg.Bus, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// As v0.6.7 created it.
	if _, err := b.js.AddConsumer("SECURITY_EVENTS", &nats.ConsumerConfig{
		Durable: engineEventsConsumer, DeliverSubject: nats.NewInbox(), FilterSubject: "sec.events.>",
		DeliverPolicy: nats.DeliverNewPolicy, AckPolicy: nats.AckExplicitPolicy,
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.SubscribeToAllEvents(func(*SecurityEvent) {}); err != nil {
		t.Fatal(err)
	}
	info, err := b.js.ConsumerInfo("SECURITY_EVENTS", engineEventsConsumer)
	if err != nil || info.Config.AckWait != busAckWait || info.Config.MaxAckPending != busEnginePending {
		t.Fatalf("%v %+v", err, info)
	}
}

func TestDamagedBusTokenIsReplaced(t *testing.T) {
	cfg := reviewConfig(t)
	path := filepath.Join(cfg.Bus.DataDir, busTokenFile)
	for _, content := range []string{"", "half a tok"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := NewEventBus(&cfg.Bus, zerolog.Nop())
		if err != nil {
			t.Fatalf("token %q: %v", content, err)
		}
		b.Close()
		if _, err := ReadEmbeddedBusToken(cfg.Bus.DataDir); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUsedBusPortIsNamed(t *testing.T) {
	cfg := reviewConfig(t)
	first, err := NewEventBus(&cfg.Bus, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	other := cfg.Bus
	other.Port, other.DataDir = first.port, t.TempDir()
	_, err = NewEventBus(&other, zerolog.Nop())
	if err == nil || !strings.Contains(err.Error(), "bus.port") {
		t.Fatal(err)
	}
}

func TestConfigIsNeverSeenHalfWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "1sec.yaml")
	data := []byte("server:\n  api_keys: [k]\n" + strings.Repeat("# filler\n", 40000))
	if err := WritePrivateConfig(path, data); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var partial atomic.Int64
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if raw, err := os.ReadFile(path); err == nil && !bytes.Equal(raw, data) {
				partial.Add(1)
			}
			time.Sleep(time.Millisecond) // without it, Windows never lets the file be replaced
		}
	})
	for range 60 {
		if err := WritePrivateConfig(path, data); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if partial.Load() > 0 {
		t.Fatalf("%d incomplete reads", partial.Load())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*"))
	if len(left) > 0 {
		t.Fatal("temporary files left:", left)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(path); err != nil || cfg.emptyFile != path {
		t.Fatal("an empty config file is not mentioned:", err)
	}
}

func reviewAlert(i int, severity Severity) *Alert {
	return NewAlert(NewSecurityEvent("auth_fortress", "y", severity, fmt.Sprint(i)), "t", "d")
}

func TestOutboxGoesOnAfterABadRecord(t *testing.T) {
	for _, damage := range []string{"removed", "corrupt", "too large"} {
		t.Run(damage, func(t *testing.T) {
			var sent atomic.Int64
			var once sync.Once
			q, err := newObserverOutbox(t.TempDir(), defaultObserverReportLimits(), func(context.Context, observerReport) (bool, error) {
				err := error(nil)
				if damage == "too large" {
					once.Do(func() { err = nats.ErrMaxPayload })
				}
				if err == nil {
					sent.Add(1)
				}
				return false, err
			}, zerolog.Nop())
			if err != nil {
				t.Fatal(err)
			}
			for i := range 3 {
				a := reviewAlert(i, SeverityHigh)
				data, _ := a.Marshal()
				if err := q.offer(observerReport{Kind: "alert", ID: a.ID, Module: a.Module, Suffix: "HIGH", Data: data}); err != nil {
					t.Fatal(err)
				}
			}
			head := q.pending[0].path
			switch damage {
			case "removed":
				err = os.Remove(head)
			case "corrupt":
				raw, _ := os.ReadFile(head)
				err = os.WriteFile(head, make([]byte, len(raw)), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			q.enable()
			eventually(t, "the two good records", func() bool { return sent.Load() == 2 && q.stats().pending == 0 })
			if s := q.stats(); s.rejected != 1 || s.blocked {
				t.Fatalf("%+v", s)
			}
			dir := q.dir
			q.cancel()
			<-q.done
			q, err = newObserverOutbox(dir, defaultObserverReportLimits(), func(context.Context, observerReport) (bool, error) { return false, nil }, zerolog.Nop())
			if err != nil {
				t.Fatal("restart:", err)
			}
			q.cancel()
			q.enable()
			<-q.done
		})
	}
}

func reviewAudit(dir string, limit int64) AuditConfig {
	return AuditConfig{Enabled: true, Dir: dir, SourceID: "s1", Endpoint: "https://127.0.0.1:1/api/v1/audit/ingest", AuthToken: AuditTokenPrefix + strings.Repeat("a", 43), MaxBytes: limit}
}

func TestAuditJournalSurvivesAPowerCut(t *testing.T) {
	dir := t.TempDir()
	a, err := NewAuditService(reviewAudit(dir, 0))
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	path := filepath.Join(dir, "s1.jsonl")
	whole, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(bytes.Clone(whole), whole[len(whole)-200:len(whole)-60]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err = NewAuditService(reviewAudit(dir, 0)); err != nil {
		t.Fatal("cut last line:", err)
	}
	if _, err := a.Record(context.Background(), AuditEvent{Kind: "request_intent", Actor: "a"}, false); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	if a, err = NewAuditService(reviewAudit(dir, 0)); err != nil {
		t.Fatal("after the repair:", err)
	}
	if n := a.Status().Records; n != 4 {
		t.Fatal("records:", n)
	}
	_ = a.Close()
	// A complete but changed line is still refused.
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(`"actor":"a"`), []byte(`"actor":"b"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = NewAuditService(reviewAudit(dir, 0)); err == nil {
		t.Fatal("a changed record was accepted")
	}
}

func TestFullAuditJournalDoesNotStopTheEngine(t *testing.T) {
	dir := t.TempDir()
	a, err := NewAuditService(reviewAudit(dir, 64<<10))
	if err != nil {
		t.Fatal(err)
	}
	for err == nil {
		_, err = a.Record(context.Background(), AuditEvent{Kind: "request_intent", Actor: "a"}, false)
	}
	_ = a.Close()
	a, err = NewAuditService(reviewAudit(dir, 64<<10))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.Status().Ready {
		t.Fatal("a full journal reads as ready")
	}
	if _, err := a.Record(context.Background(), AuditEvent{Kind: "request_intent", Actor: "a"}, false); err == nil {
		t.Fatal("an audited action went through without a record")
	}
}

// A flood of newer alerts pushes a critical one out of the store. That must not
// count as somebody having answered it.
func TestAlertFloodDoesNotCancelEscalation(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 5)
	em := NewEscalationManager(zerolog.Nop(), EscalationConfig{Enabled: true, Timeouts: map[string]EscalationTimer{
		"HIGH": {Timeout: 50 * time.Millisecond, EscalateTo: "CRITICAL", MaxEscalations: 1},
	}}, p)
	defer em.Stop()
	escalated := make(chan string, 4)
	em.AddHandler(func(e *EscalationEvent, a *Alert) { escalated <- e.AlertID + a.Severity.String() })
	a := reviewAlert(0, SeverityHigh)
	p.Process(a)
	em.Track(a)
	for i := range 20 {
		p.Process(reviewAlert(i, SeverityLow))
	}
	select {
	case id := <-escalated:
		if id != a.ID+"CRITICAL" {
			t.Fatal(id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the escalation was cancelled")
	}
	if a.Severity != SeverityHigh {
		t.Fatal("the escalation changed an alert that others hold")
	}
}

func TestEscalationListKeepsTheSevereOnes(t *testing.T) {
	long := EscalationTimer{Timeout: time.Hour, EscalateTo: "CRITICAL", MaxEscalations: 1}
	em := NewEscalationManager(zerolog.Nop(), EscalationConfig{Enabled: true, Timeouts: map[string]EscalationTimer{"LOW": long, "HIGH": long}}, NewAlertPipeline(zerolog.Nop(), 5))
	defer em.Stop()
	for i := range maxTracked {
		em.Track(reviewAlert(i, SeverityLow))
	}
	severe := reviewAlert(1, SeverityHigh)
	em.Track(severe)
	em.Track(reviewAlert(2, SeverityLow))
	if em.tracked[severe.ID] == nil || len(em.tracked) != maxTracked || em.dropped != 2 {
		t.Fatal(len(em.tracked), em.dropped)
	}
	em.Clear()
	if len(em.tracked) != 0 || em.waiting[SeverityLow] != 0 || em.waiting[SeverityHigh] != 0 {
		t.Fatal(em.waiting)
	}
}

func TestShutdownTwice(t *testing.T) {
	e, err := NewEngine(reviewConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	e.Shutdown()
	e.Shutdown()
}

func TestAlertsAreReadableWhileTheyChange(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 10)
	a := reviewAlert(1, SeverityHigh)
	p.Process(a)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			for _, x := range p.GetAlerts(SeverityInfo, 5) {
				_, _ = json.Marshal(x)
			}
		}
	})
	for i := range 1000 {
		p.UpdateAlertStatus(a.ID, AlertStatus(i%3))
		p.setSeverity(a.ID, Severity(i%5))
	}
	wg.Wait()
}

// A summary cut inside a letter is repaired on its way. The signature must
// still match, or an attacker could hide a finding with one accented letter.
func TestSensorFindingWithACutLetterVerifies(t *testing.T) {
	r, err := NewSensorRegistry(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	info, _, err := r.Enroll(SensorSpec{ID: "s1", HostID: "h1", Scopes: []SensorScope{{"runtime_watcher", "process_start"}}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"café", "café"[:4], `typed \ufffd`, "real \uFFFD"} {
		e := NewSecurityEvent("runtime_watcher", "process_start", SeverityInfo, "x")
		if err := r.BindEvent(info, e); err != nil {
			t.Fatal(err)
		}
		d := NewDerivedEvent(e, "runtime_watcher", "suspicious_process", SeverityHigh, text)
		if err := r.signLocked(d); err != nil {
			t.Fatal(err)
		}
		wire, _ := d.Marshal()
		back, err := UnmarshalSecurityEvent(wire)
		if err != nil || !r.VerifyEvent(back) {
			t.Errorf("%q was refused: %v", text, err)
		}
		back.Summary += "x"
		if r.VerifyEvent(back) {
			t.Errorf("%q: a changed finding was accepted", text)
		}
	}
}
