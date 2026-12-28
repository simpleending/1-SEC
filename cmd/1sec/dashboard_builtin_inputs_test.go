package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDashboardDisplayCells(t *testing.T) {
	for i := 0; i <= 255; i++ {
		value := "x" + string([]byte{byte(i)}) + "y"
		if plainMonitorText(value) != (i >= 32 && i <= 126) {
			t.Fatalf("unexpected classification of %02x", i)
		}
	}
	for _, tc := range []struct {
		text  string
		width int
		want  string
	}{
		{"", 0, ""}, {"example", 7, "example"}, {"example", 6, "exa..."},
		{"  x ", 4, "  x "}, {"abcdef", 2, ".."},
		{"a\tb\rc\nd\x7f", 8, "a b c d "},
		{"\x1b[1;35mexample\x1b[0m", 50, "example"},
		{"\x1b[1;35mexample\x1b[0m", 5, "ex..."},
		{"a\u200bb", 10, "a b"}, {"a\u754cb", 4, "a\u754cb"},
		{"a\u754cb", 3, "..."}, {"a\u754cbcd", 5, "a..."},
	} {
		if got := monitorFit(tc.text, tc.width); got != tc.want {
			t.Fatalf("fit(%q, %d) = %q, want %q", tc.text, tc.width, got, tc.want)
		}
	}
}

func inputRosterFixture(name string) map[string]any {
	return map[string]any{"name": name, "enabled": true, "input_summary": json.RawMessage(selectedInputFixture)}
}

func TestDashboardBuiltinDenominator(t *testing.T) {
	if len(allModules) != 16 {
		t.Fatal("review the catalog denominator")
	}
	for _, mod := range allModules {
		t.Run(mod.Name, func(t *testing.T) {
			m := inputRosterFixture(mod.Name)
			m["input_summary"] = json.RawMessage(`{"samples":1,"reported":1,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0,"last":"reported","last_receipt":"2026-12-19T09:00:00Z"}`)
			s := fixtureInputView(t, inputRosterClock, []map[string]any{m})
			f := monitorFrame{status: s}
			for _, w := range []int{32, 44, 57, 64, 79, 92, 112} {
				got := f.render(w+1, 24, monitorOptions{terminal: true})
				if !strings.Contains(got, "gaps 0") && !strings.Contains(got, "gaps since start 0") {
					t.Fatalf("missing measured zero: %q", got)
				}
				for _, text := range []string{"1/1 modules enabled", "Built-ins 1/16 sampled 15 absent"} {
					if !strings.Contains(got, text) {
						t.Fatalf("width %d, missing %q in %q", w, text, got)
					}
				}
			}
		})
	}
}

const inputRosterClock = "\"2026-12-19T09:00:30Z\""

func TestDashboardBuiltinRosterStates(t *testing.T) {
	partial := inputRosterFixture("api_fortress")
	off := inputRosterFixture("iot_shield")
	off["enabled"] = false
	empty := inputRosterFixture("runtime_watcher")
	empty["input_summary"] = json.RawMessage(zeroSelectedInputFixture)
	custom := inputRosterFixture("private-other")
	duplicate := inputRosterFixture("api_fortress ")
	unknown := inputRosterFixture("network_guardian")
	delete(unknown, "enabled")
	invalid := inputRosterFixture("auth_fortress")
	invalid["input_summary"] = map[string]any{"samples": 1}
	future := inputRosterFixture("cloud_posture")
	future["input_summary"] = json.RawMessage(sampleReceipt("2026-12-19T09:00:31Z"))
	oversized := make([]map[string]any, maxInputEvidenceModules+1)
	for i := range oversized {
		oversized[i] = partial
	}
	var all, disabled []map[string]any
	for _, m := range allModules {
		all = append(all, inputRosterFixture(m.Name))
		disabled = append(disabled, map[string]any{"name": m.Name, "enabled": false})
	}
	for _, tc := range []struct {
		name string
		rows []map[string]any
		want string
	}{
		{"missing", nil, "Built-ins: roster unknown"},
		{"empty", []map[string]any{}, "Built-ins 0/16 sampled 16 absent"},
		{"too-many", oversized, "Built-ins: roster unknown"},
		{"mixed", []map[string]any{partial, off, empty, custom, unknown, invalid, future}, "Built-ins 1/16 sampled 10 absent | 1 off 1 empty 3 unknown | 1 other"},
		{"all-sampled", all, "Built-ins 16/16 sampled 0 absent | 0 off 0 empty 0 unknown | 0 other"},
		{"disabled", disabled, "Built-ins 0/16 sampled 0 absent | 16 off 0 empty 0 unknown | 0 other"},
		{"extra", []map[string]any{custom}, "Built-ins 0/16 sampled 16 absent | 0 off 0 empty 0 unknown | 1 other"},
		{"duplicate", []map[string]any{partial, partial}, "Built-ins 0/16 sampled 15 absent | 0 off 0 empty 1 unknown | 0 other"},
		{"trim-collision", []map[string]any{partial, duplicate}, "Built-ins 0/16 sampled 15 absent | 0 off 0 empty 1 unknown | 1 other"},
		{"trim-only", []map[string]any{duplicate}, "Built-ins 0/16 sampled 16 absent | 0 off 0 empty 0 unknown | 1 other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixtureInputView(t, inputRosterClock, tc.rows)
			f := monitorFrame{status: s}
			for _, opt := range []monitorOptions{{once: true}, {terminal: true}, {terminal: true, color: true}, {once: true, full: true}} {
				got := monitorSGR.ReplaceAllString(f.render(81, 24, opt), "")
				if !strings.Contains(got, tc.want) || strings.Contains(got, "private-other") || strings.Count(got, "Built-ins") != 1 {
					t.Fatalf("want %q in %q", tc.want, got)
				}
				if strings.Contains(tc.want, "roster unknown") && strings.Contains(got, "0/16 sampled") {
					t.Fatal("missing data became zero")
				}
			}
			if s.Modules == nil || len(s.Modules) > maxInputEvidenceModules {
				return
			}
			saved := summarizeInputs("example", s, nil)
			absent := 0
			for _, row := range saved.Modules {
				if row.State == "absent" {
					absent++
				}
			}
			want := fmt.Sprintf("Built-ins %d/16 sampled %d absent", saved.Sampled, absent)
			for w := 32; w <= 112; w++ {
				got := f.render(w+1, 30, monitorOptions{once: true})
				if !strings.Contains(got, want) {
					t.Fatalf("width %d disagrees with saved report: %q", w, got)
				}
				for _, line := range strings.Split(got, "\n") {
					if strings.HasPrefix(line, "Built-ins") && (len(line) > w || strings.HasSuffix(line, "...")) {
						t.Fatal(w, line)
					}
				}
			}
		})
	}
}

func TestDashboardAbsentBuiltinDetails(t *testing.T) {
	s := fixtureInputView(t, inputRosterClock, []map[string]any{inputRosterFixture("api_fortress"), inputRosterFixture("private-other")})
	var got strings.Builder
	selectedEvidence(s, time.Time{}, &got)
	_, absent, ok := strings.Cut(got.String(), "Absent from reply")
	if !ok || strings.Contains(absent, "api_fortress") || strings.Contains(absent, "private-other") {
		t.Fatal(got.String())
	}
	for _, m := range allModules {
		if m.Name != "api_fortress" && strings.Count(absent, m.Name) != 1 {
			t.Fatal(m.Name, absent)
		}
	}
	for _, line := range strings.Split(absent, "\n") {
		if len(line) > 80 {
			t.Fatal(line)
		}
	}
}
