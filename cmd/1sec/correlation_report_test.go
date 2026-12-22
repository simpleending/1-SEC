package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCorrelationReportDistinguishesMissingAndEmpty(t *testing.T) {
	for _, tc := range []struct{ body, expect string }{
		{"", "evidence unavailable"},
		{"{}", "details unavailable"},
		{`{"status":"not_started"}`, "Correlator not started"},
		{`{"active_sources":1}`, "details unavailable"},
		{`{"active_sources":0}`, "No active IP correlation windows."},
		{`{"active_sources":1,"sources":[null]}`, "unknown"},
		{`{"active_sources":1,"sources":[{"modules":{"z":1,"a":1}}]}`, "2 (a, z)"},
	} {
		for _, brief := range []bool{true, false} {
			var b bytes.Buffer
			renderCorrelationReport(&b, []byte(tc.body), brief)
			if !strings.Contains(b.String(), tc.expect) || strings.Contains(b.String(), "<nil>") || strings.Contains(b.String(), "No active IP") != strings.HasPrefix(tc.expect, "No active IP") {
				t.Errorf("body %s compact %t got %s", tc.body, brief, b.String())
			}
		}
	}
}

func TestShellCompletionsIncludeProtectionAndMonitoring(t *testing.T) {
	for name, gen := range map[string]func() string{"bash": bashCompletions, "zsh": zshCompletions, "fish": fishCompletions, "pwsh": powershellCompletions} {
		text := gen()
		for _, word := range []string{"protect", "hold-seconds", "rate-denials", "auth-log", "dashboard", "once", "full", "correlator"} {
			if !strings.Contains(text, word) {
				t.Errorf("%s omits %s", name, word)
			}
		}
	}
	if suggest("protec") != "protect" {
		t.Fatal("missing protect correction")
	}
}
