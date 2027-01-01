package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

// Seen on a real server: with Windows Firewall off, the rule was there and
// blocked nothing, but the block was reported as made.
func TestWindowsBlockNeedsAnActiveFirewall(t *testing.T) {
	for profiles, want := range map[string]string{"2=1\r\n": "", "2=1\r\n4=0\r\n": "public", "1=0": "domain", "": "", "?": ""} {
		fw := &countingFirewall{rules: map[string]int{}}
		run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name != "powershell" {
				return fw.run(ctx, name, args...)
			}
			if profiles == "?" {
				return nil, errors.New("not here")
			}
			return []byte(profiles), nil
		}
		e := &BlockIPExecutor{goos: "windows", run: run}
		err := blockFor(e, "198.51.100.7", "1h")
		rules := fw.count(windowsBlockRule("198.51.100.7"))
		if want == "" && (err != nil || rules != 1) || want != "" && (err == nil || !strings.Contains(err.Error(), want) || rules != 0 || e.ledger.has("198.51.100.7")) {
			t.Errorf("%q: %v, %d rules", profiles, err, rules)
		}
		e.ledger.close()
	}
}

// Seen on a real Mac: alerts that waited to be stored when the engine was
// killed were missing from the list until the second start.
func TestAlertsWaitingAtACrashAreListedAfterTheNextStart(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Bus.DataDir, cfg.Bus.Port = t.TempDir(), -1
	cfg.Server.Port = 0
	for name, m := range cfg.Modules {
		m.Enabled = false
		cfg.Modules[name] = m
	}
	if cfg.Enforcement != nil {
		cfg.Enforcement.Enabled = false
	}
	// The queue as a killed engine leaves it.
	crashed := &EventBus{logger: zerolog.Nop(), metrics: &BusMetrics{}}
	if err := crashed.startObserverReports(cfg.Bus); err != nil {
		t.Fatal(err)
	}
	const many = 300
	for i := range many {
		crashed.reportPipelineAlert(NewAlert(NewSecurityEvent("test", "test", SeverityHigh, "x"), fmt.Sprint("waiting ", i), "text"))
	}
	crashed.observerReports.cancel()
	<-crashed.observerReports.done
	if n := crashed.observerReports.counts.rejected; n > 0 {
		t.Fatalf("%d alerts were not taken into the queue", n)
	}

	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Shutdown() }()
	found := 0
	for _, a := range e.Pipeline.GetAlerts(SeverityInfo, 10000) {
		if strings.HasPrefix(a.Title, "waiting ") {
			found++
		}
	}
	if found != many {
		t.Fatalf("%d of %d alerts are listed", found, many)
	}
}
