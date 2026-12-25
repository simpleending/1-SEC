package core

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog"
)

func TestAFloodCannotPushARareAlertOut(t *testing.T) {
	alert := func(module string, severity Severity, source string) *Alert {
		a := newTestAlert(module, "t", severity)
		a.Metadata = map[string]any{"source_ip": source}
		return a
	}
	p := newTestPipeline(1000)
	rare := alert("ransomware", SeverityCritical, "10.0.0.1")
	quiet := alert("injection", SeverityHigh, "10.0.0.2") // the same kind as the flood, another address
	p.Process(rare)
	p.Process(quiet)
	for i := range 20000 {
		p.Process(alert("injection", SeverityHigh, fmt.Sprint("203.0.113.", i%5)))
		p.Process(alert("network", SeverityMedium, fmt.Sprint(i))) // from many addresses
	}
	if p.GetAlertByID(rare.ID) == nil || p.GetAlertByID(quiet.ID) == nil {
		t.Error("a flood pushed a rare alert out")
	}
	if n := p.Count(); n > 1000 || n < 900 {
		t.Errorf("%d alerts are kept", n)
	}
	// The newest ones stay, in their order.
	list := p.GetAlerts(SeverityInfo, 1000)
	for i := 1; i < len(list); i++ {
		if list[i].Timestamp.After(list[i-1].Timestamp) {
			t.Fatal("the order changed")
		}
	}
	if list[0].Module != "network" || list[1].Module != "injection" {
		t.Error("the newest alerts are missing")
	}
}

func TestMakeRoomDropsExactlyTheOldest(t *testing.T) {
	for _, total := range []int{1, 2, 7, 100} {
		for drop := 1; drop <= total; drop++ {
			for _, kinds := range []int{1, 3, 100} {
				var alerts []*Alert
				for i := range total {
					alerts = append(alerts, &Alert{ID: fmt.Sprint(i), Module: fmt.Sprint(i % kinds)})
				}
				kept := makeRoom(alerts, drop)
				if len(kept) != total-drop {
					t.Fatalf("%d of %d alerts in %d kinds: %d left", drop, total, kinds, len(kept))
				}
				if kinds != 3 && kept != nil && len(kept) > 0 && kept[0].ID != fmt.Sprint(drop) {
					t.Fatalf("%d of %d alerts in %d kinds: the oldest left is %s", drop, total, kinds, kept[0].ID)
				}
			}
		}
	}
}

func TestMakeRoomIsFast(t *testing.T) {
	alerts := make([]*Alert, 100000)
	for i := range alerts {
		alerts[i] = &Alert{Module: fmt.Sprint(i % 16), Type: fmt.Sprint(i % 200), Metadata: map[string]any{"source_ip": fmt.Sprint(i % 5000)}}
	}
	start := time.Now()
	if makeRoom(alerts, 10000); time.Since(start) > 5*time.Second {
		t.Errorf("it took %s, and new alerts wait for it", time.Since(start))
	}
	t.Log(time.Since(start))
}

func TestLiveViewShowsTheRareAlertDuringAFlood(t *testing.T) {
	p := newTestPipeline(10000)
	rare := newTestAlert("ransomware", "wiper", SeverityCritical)
	p.Process(rare)
	handled := newTestAlert("injection", "sql", SeverityHigh)
	p.Process(handled)
	p.UpdateAlertStatus(handled.ID, AlertStatusResolved)
	var last *Alert
	for range 9000 {
		last = newTestAlert("injection", "sql", SeverityHigh)
		p.Process(last)
	}
	kinds := p.newestKinds(50)
	if len(kinds) != 3 || kinds[0].newest.ID != last.ID || kinds[0].count != 9000 || kinds[1].newest.ID != handled.ID || kinds[2].newest.ID != rare.ID {
		t.Errorf("%+v", kinds)
	}
	if got := p.newestKinds(1); len(got) != 1 {
		t.Error(got)
	}
	for range 2 {
		long := newTestAlert("injection", "sql", SeverityHigh)
		long.Title = strings.Repeat("ä", 1000)
		p.Process(long)
	}
	e := &Engine{Config: DefaultConfig(), Pipeline: p, Registry: NewModuleRegistry(zerolog.Nop())}
	if title := e.LiveView(false).Alerts[0].Title; utf8.RuneCountInString(title) != liveText || !strings.HasSuffix(title, "… (2 times)") {
		t.Error("a long title is too long for the hosted dashboard, or its count is missing:", title)
	}
	p.DeleteAlert(p.newestKinds(1)[0].newest.ID)
	p.DeleteAlert(p.newestKinds(1)[0].newest.ID)
	view := e.LiveView(false)
	if len(view.Alerts) != 3 || view.Alerts[0].Title != last.Title+" (9000 times)" || view.Alerts[2].Title != rare.Title {
		t.Errorf("%+v", view.Alerts)
	}
}

func TestOpenAlertsLeavesOutHandledOnes(t *testing.T) {
	p := newTestPipeline(10)
	for _, severity := range []Severity{SeverityCritical, SeverityHigh, SeverityHigh, SeverityLow} {
		p.Process(newTestAlert("injection", "sql", severity))
	}
	p.UpdateAlertStatus(p.alerts[1].ID, AlertStatusResolved)
	if open := p.OpenAlerts(); open["CRITICAL"] != 1 || open["HIGH"] != 1 || open["LOW"] != 1 {
		t.Error(open)
	}
}
