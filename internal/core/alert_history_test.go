package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func historyBus(t *testing.T, cfg *BusConfig, max int) (*EventBus, *AlertPipeline, int) {
	t.Helper()
	bus, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	p := NewAlertPipeline(zerolog.Nop(), max)
	p.AddHandler(func(a *Alert) {
		if err := bus.PublishAlert(a); err != nil {
			t.Error(err)
		}
	})
	n, err := p.restore(bus)
	if err != nil {
		t.Fatal(err)
	}
	return bus, p, n
}

func TestAlertListSurvivesRestart(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	bus, p, n := historyBus(t, cfg, 100)
	if n != 0 {
		t.Fatalf("%d alerts in a new store", n)
	}
	raise := func(p *AlertPipeline, title string) string {
		event := NewSecurityEvent("test", "test", SeverityHigh, title)
		event.SourceIP = "192.0.2.7"
		alert := NewAlert(event, title, "text")
		alert.Metadata["big"] = int64(9007199254740993)
		alert.Mitigations = []string{"first step"}
		p.Process(alert)
		return alert.ID
	}
	raise(p, "before the list was cleared")
	time.Sleep(20 * time.Millisecond)
	if p.ClearAlerts() != 1 {
		t.Fatal("not cleared")
	}
	time.Sleep(20 * time.Millisecond)
	var ids []string
	for i := range 5 {
		ids = append(ids, raise(p, fmt.Sprint("alert ", i)))
	}
	p.UpdateAlertStatus(ids[1], AlertStatusFalsePositive)
	p.UpdateAlertStatus(ids[1], AlertStatusResolved)
	p.setSeverity(ids[2], SeverityCritical)
	if !p.DeleteAlert(ids[3]) || p.DeleteAlert("unknown") {
		t.Fatal("wrong answer to delete")
	}
	before, _ := json.Marshal(p.GetAlerts(SeverityInfo, 100))
	_ = bus.Close()

	// A power loss can cut off the last line.
	path := filepath.Join(cfg.DataDir, alertChangesFile)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"id":"half`)
	_ = f.Close()

	for round := range 2 { // the tidied file must give the same list
		bus, p, n = historyBus(t, cfg, 100)
		after, _ := json.Marshal(p.GetAlerts(SeverityInfo, 100))
		if n != 4 || string(after) != string(before) {
			t.Fatalf("round %d: %d alerts\nbefore %s\nafter  %s", round, n, before, after)
		}
		if info, err := bus.js.StreamInfo(alertStreamName); err != nil || info.State.Msgs != 6 {
			t.Fatalf("restoring published again: %+v %v", info, err)
		}
		_ = bus.Close()
	}

	// Only two fit: the newest, and the only critical one. The deleted ids[3]
	// takes no place. Later alerts follow them.
	_, p, n = historyBus(t, cfg, 2)
	if got := p.GetAlerts(SeverityInfo, 10); n != 2 || got[0].ID != ids[4] || got[1].ID != ids[2] {
		t.Fatalf("%d alerts, newest %v", n, got)
	}
	last := raise(p, "after the restart")
	if got := p.GetAlerts(SeverityInfo, 10); len(got) != 2 || got[0].ID != last {
		t.Fatalf("wrong order: %v", got)
	}
}

func TestRestoredAlertsRunNoHandler(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	bus, p, _ := historyBus(t, cfg, 10)
	event := NewSecurityEvent("test", "test", SeverityHigh, "x")
	event.Sensor = &SensorEvidence{}
	event.sensorAuthority = &sensorAuthority{}
	p.Process(NewAlert(event, "x", "x"))
	_ = bus.Close()

	bus, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	p = NewAlertPipeline(zerolog.Nop(), 10)
	p.AddHandler(func(*Alert) { t.Error("a restored alert reached a handler") })
	if n, err := p.restore(bus); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if a := p.GetAlerts(SeverityInfo, 1)[0]; sensorResponseAllowed(a, ActionBlockIP) {
		t.Error("a restored sensor alert may start a response")
	}
}

func TestUnreadableChangesDoNotShowDeletedAlerts(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	bus, p, _ := historyBus(t, cfg, 10)
	p.Process(NewAlert(NewSecurityEvent("test", "test", SeverityHigh, "x"), "x", "x"))
	_ = bus.Close()
	if err := os.Mkdir(filepath.Join(cfg.DataDir, alertChangesFile), 0o700); err != nil {
		t.Fatal(err)
	}
	bus, err := NewEventBus(cfg, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	p = NewAlertPipeline(zerolog.Nop(), 10)
	if n, err := p.restore(bus); err == nil || n != 0 || p.Count() != 0 {
		t.Fatal(n, err)
	}
}

func TestARareAlertSurvivesAFloodAndARestart(t *testing.T) {
	cfg := &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}
	bus, p, _ := historyBus(t, cfg, 10)
	rare := NewAlert(NewSecurityEvent("ransomware", "encryption", SeverityCritical, "x"), "files", "x")
	p.Process(rare)
	last, deleted := "", ""
	for i := range 2500 { // more than one round of making room
		event := NewSecurityEvent("network", "scan", SeverityLow, `"type":"x"`)
		event.SourceIP = fmt.Sprint("203.0.113.", i%250)
		a := NewAlert(event, "scan", "x")
		last = a.ID
		p.Process(a)
		if i == 5 {
			deleted = a.ID
			p.DeleteAlert(deleted)
		}
	}
	_ = bus.Close()
	bus, p, n := historyBus(t, cfg, 10)
	if list := p.GetAlerts(SeverityInfo, 10); p.GetAlertByID(rare.ID) == nil || list[0].ID != last || n > 10 {
		t.Fatalf("%d alerts are back, without the rare or the newest one", n)
	}
	_ = bus.Close()
	if _, p, n = historyBus(t, cfg, 5000); n != 2500 || p.GetAlertByID(deleted) != nil { // a larger list later
		t.Fatalf("%d alerts, or the deleted one is back", n)
	}
}
