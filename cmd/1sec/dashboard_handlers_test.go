package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func handlerFixture(t *testing.T) ([]byte, monitorStatus) {
	t.Helper()
	rows := make([]map[string]any, len(allModules))
	for i, mod := range allModules {
		a := core.ModuleActivity{State: "working", Handled: uint64(i + 2), Failed: 1}
		enabled := true
		switch i {
		case 0:
			a.State, a.InFlight = "stuck", 2
		case 1:
			a.State = "failing"
		case 2:
			a = core.ModuleActivity{State: "quiet"}
		case 3, 4:
			a.State, enabled = "not_running", i == 3
		case 5:
			a.Handled = ^uint64(0)
		}
		rows[len(rows)-1-i] = map[string]any{"name": mod.Name, "enabled": enabled, "activity": a, "description": "example"}
	}
	// Reverse order deliberately. Neither view may depend on registry order.
	reply, err := json.Marshal(map[string]any{"modules": rows, "status": "running",
		"modules_total": len(rows), "alerts_total": 0, "bus_connected": true,
		"version": "fixture", "timestamp": "2026-12-10T08:05:06Z"})
	if err != nil {
		t.Fatal(err)
	}
	var s monitorStatus
	if err := json.Unmarshal(reply, &s); err != nil {
		t.Fatal(err)
	}
	return reply, s
}

func TestBuiltInHandlersStatusAndDashboard(t *testing.T) {
	reply, s := handlerFixture(t)
	r := moduleHandlers(s)
	if len(r.rows) != 16 || r.counts["working"] != 11 || r.counts["unknown"] != 0 {
		t.Fatalf("unexpected counts %v", r.counts)
	}
	for _, state := range []string{"quiet", "stuck", "failing", "stopped", "off"} {
		if r.counts[state] != 1 {
			t.Errorf("missing %s in %v", state, r.counts)
		}
	}
	_, modules, err := parseStatusResponse(reply)
	if err != nil {
		t.Fatal(err)
	}
	var status strings.Builder
	writeStatusHandlers(&status, modules)
	table := strings.Join(r.lines(0), "\n")
	full := monitorFrame{status: s}.render(35, 0, monitorOptions{once: true, full: true})
	if status.String() != table+"\n" || !strings.Contains(full, table) {
		t.Fatalf("status and full snapshot disagree\n%s\n%s", status.String(), full)
	}
	for i, mod := range allModules {
		if r.rows[i].name != mod.Name || strings.Count(table, mod.Name) != 1 {
			t.Errorf("catalog mismatch at %d for %s", i, mod.Name)
		}
	}
	for _, want := range []string{"Finished includes failures", "does not confirm detection", "18446744073709551615", "In flight"} {
		if !strings.Contains(table, want) {
			t.Errorf("missing %q from %s", want, table)
		}
	}
	if got := strings.Fields(r.lines(0)[3]); strings.Join(got[1:], " ") != "stuck 2 1 2" {
		t.Errorf("a failed call was double-counted: %q", got)
	}
}

func TestBuiltInHandlersRejectIncompleteStates(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name, raw string
		enabled   *bool
	}{
		{"old", "", &yes}, {"null", "null", &yes}, {"array", "[]", &yes},
		{"state only", `{"state":"quiet"}`, &yes},
		{"unknown enabled", `{"state":"working","events_handled":2,"events_failed":0,"in_flight":1}`, nil},
		{"conflict", `{"state":"working","events_handled":2,"events_failed":0,"in_flight":1}`, &no},
		{"unknown state", `{"state":"private value","events_handled":2,"events_failed":1,"in_flight":1}`, &yes},
		{"unreported", `{"state":"working","events_handled":2,"events_failed":null,"in_flight":1}`, &yes},
		{"negative", `{"state":"working","events_handled":2,"events_failed":0,"in_flight":-1}`, &yes},
		{"fraction", `{"state":"working","events_handled":2.1,"events_failed":0,"in_flight":1}`, &yes},
		{"overflow", `{"state":"working","events_handled":18446744073709551616,"events_failed":0,"in_flight":1}`, &yes},
		{"impossible", `{"state":"failing","events_handled":1,"events_failed":2,"in_flight":1}`, &yes},
		{"no failure", `{"state":"failing","events_handled":2,"events_failed":0,"in_flight":1}`, &yes},
		{"no work", `{"state":"working","events_handled":0,"events_failed":0,"in_flight":1}`, &yes},
		{"no pending", `{"state":"stuck","events_handled":2,"events_failed":1,"in_flight":0}`, &yes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := monitorModule{Enabled: tc.enabled, Activity: json.RawMessage(tc.raw)}
			if state, a := m.handler(); state != "unknown" || a != nil {
				t.Fatalf("false result %q %+v", state, a)
			}
		})
	}
}

func TestBuiltInHandlersExcludeAmbiguity(t *testing.T) {
	_, s := handlerFixture(t)
	m := s.Modules[0]
	for _, name := range []string{m.Name, m.Name + " ", "\x1b[31m" + m.Name} {
		copy := s
		m2 := m
		m2.Name = name
		copy.Modules = append(copy.Modules, m2)
		r := moduleHandlers(copy)
		if r.counts["unknown"] != 1 || r.counts["working"] != 10 {
			t.Errorf("ambiguous %q: %v", name, r.counts)
		}
	}
	s.Modules[0].Name = "private-extension"
	s.Modules[1].Activity = json.RawMessage(`{"state":"private detail"}`)
	r := moduleHandlers(s)
	if r.counts["unknown"] != 2 || strings.Contains(strings.Join(r.lines(0), "\n"), "private") {
		t.Errorf("bad or extra labels appeared: %v", r)
	}
	for _, rows := range [][]monitorModule{nil, {}, make([]monitorModule, maxInputEvidenceModules+1), {{Name: m.Name, Enabled: m.Enabled}}} {
		s.Modules = rows
		r := moduleHandlers(s)
		if got, warn := r.summary(32); !warn || got != "Built-in handlers unknown" || len(r.lines(0)) != 1 {
			t.Errorf("unsupported reply invented activity: %q", got)
		}
	}
}

func TestBuiltInHandlersRespectTerminalSpace(t *testing.T) {
	_, s := handlerFixture(t)
	r := moduleHandlers(s)
	for width := 32; width <= 112; width++ {
		summary, warn := r.summary(width)
		if !warn || len(summary) > width || !strings.Contains(summary, "unknown") {
			t.Fatalf("width %d, bad warning %q", width, summary)
		}
		for _, line := range r.lines(width) {
			if len(line) > width || strings.Contains(line, "...") {
				t.Fatalf("width %d, incomplete count %q", width, line)
			}
		}
	}
	for _, w := range []int{32, 42, 58, 72, 80, 112} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			f := monitorFrame{status: s, issues: []string{"metrics unavailable", "alerts unavailable"}}
			critical, high := int64(14), int64(27)
			f.status.Open.Critical, f.status.Open.High = &critical, &high
			summary, _ := r.summary(w)
			snapshot := f.render(w+1, 0, monitorOptions{once: true})
			if !strings.Contains(snapshot, summary) || strings.Count(snapshot, summary) != 1 {
				t.Errorf("missing summary: %q", snapshot)
			}
			opt := monitorOptions{terminal: true}
			for h := 9; h <= 48; h++ {
				screen := f.render(w+1, h, opt)
				if strings.Count(screen, "\r\n")+1 > h || !strings.Contains(screen, "Ctrl+C") {
					t.Fatalf("height %d: %q", h, screen)
				}
				if h == 48 && (!strings.Contains(screen, summary) || !strings.Contains(screen, "14") || !strings.Contains(screen, "27")) {
					t.Errorf("height %d: %q", h, screen)
				}
			}
		})
	}
}

func TestBuiltInHandlerStateAcrossCatalog(t *testing.T) {
	for _, tc := range []struct {
		want    string
		enabled bool
		value   core.ModuleActivity
		warn    bool
	}{
		{"working", true, core.ModuleActivity{State: "working", Handled: 2, Failed: 1}, false},
		{"quiet", true, core.ModuleActivity{State: "quiet", InFlight: 1}, false},
		{"quiet", true, core.ModuleActivity{State: "quiet", Handled: 2, Failed: 1}, false},
		{"stuck", true, core.ModuleActivity{State: "stuck", InFlight: 1}, true},
		{"failing", true, core.ModuleActivity{State: "failing", Handled: 2, Failed: 2}, true},
		{"stopped", true, core.ModuleActivity{State: "not_running"}, true},
		{"off", false, core.ModuleActivity{State: "not_running", Handled: 4}, false},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		var s monitorStatus
		for _, mod := range allModules {
			s.Modules = append(s.Modules, monitorModule{Name: mod.Name, Enabled: &tc.enabled, Activity: raw})
		}
		r := moduleHandlers(s)
		if r.counts[tc.want] != len(allModules) {
			t.Errorf("state %s: %v", tc.want, r.counts)
		}
		for width := 32; width <= 112; width++ {
			line, warn := r.summary(width)
			if warn != tc.warn || len(line) > width || !strings.Contains(line, "16") {
				t.Fatalf("state %s at %d: %q, warning %t", tc.want, width, line, warn)
			}
		}
	}
}

func TestBuiltInHandlersKeepPriorityRows(t *testing.T) {
	_, s := handlerFixture(t)
	f := monitorFrame{status: s, issues: []string{"status incomplete", "metrics connection failed", "approvals timed out"}}
	f.status.FileReaders = []byte(readerFixtureMax)
	n := int64(9223372036854775807)
	f.status.Open.High, f.status.Open.Critical = &n, &n
	for _, w := range []int{32, 58, 80, 112} {
		for h := 9; h <= 48; h++ {
			out := alertFrameText(f, w, h, monitorOptions{terminal: true, color: true})
			totals := strings.Contains(out, "9223372036854775807 high") && strings.Contains(out, "9223372036854775807 critical")
			if !strings.Contains(out, "PARTIAL") || !strings.Contains(out, "Ctrl+C") ||
				(!totals && !strings.Contains(out, "Open critical+high --once --full")) {
				t.Fatalf("missing notice or alert count at %dx%d: %q", w, h, out)
			}
			if h == 48 && (!strings.Contains(out, "Handlers") || strings.Count(out, "18446744073709551615") != 4) {
				t.Errorf("lost handler state or reader count at %dx%d: %q", w, h, out)
			}
		}
	}
}
