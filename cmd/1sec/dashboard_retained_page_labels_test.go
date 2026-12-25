package main

import (
	"strconv"
	"strings"
	"testing"
)

func TestMonitorRetainedPageLabelUncertainty(t *testing.T) {
	high := monitorAlert{Severity: "HIGH", Status: "OPEN"}
	lower := monitorAlert{Severity: "INFO", Status: "OPEN"}
	unknownSeverity := monitorAlert{Severity: "UNKNOWN", Status: "OPEN"}
	unknownStatus := monitorAlert{Severity: "CRITICAL", Status: "FUTURE_STATE"}
	total := int64(21)
	for _, tc := range []struct {
		name string
		rows []monitorAlert
		want string
	}{
		{"no page", nil, "21 retained   / page unavailable"},
		{"reported empty", []monitorAlert{}, "0 high/critical in latest 0 (open)"},
		{"all known", []monitorAlert{high, lower}, "1 high/critical in latest 2 (open)"},
		{"unfamiliar severity", []monitorAlert{unknownSeverity}, "1 unclassified; 0 known open high/critical in latest 1"},
		{"unfamiliar status", []monitorAlert{unknownStatus}, "1 unclassified; 0 known open high/critical in latest 1"},
		{"preserve known matches", []monitorAlert{high, unknownSeverity, unknownStatus}, "2 unclassified; 1 known open high/critical in latest 3"},
		{"one field rules out match", []monitorAlert{
			{Severity: "FUTURE_LEVEL", Status: "RESOLVED"}, {Severity: "LOW", Status: "FUTURE_STATE"},
		}, "0 high/critical in latest 2 (open)"},
		{"both unfamiliar", []monitorAlert{{Severity: "FUTURE_LEVEL", Status: "FUTURE_STATE"}}, "1 unclassified; 0 known open high/critical in latest 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := monitorFrame{status: monitorStatus{Retained: &total}, alerts: tc.rows}
			output := frame.render(113, 0, monitorOptions{once: true})
			if !strings.Contains(output, tc.want) {
				t.Errorf("report lacks %q: %s", tc.want, output)
			}
			if strings.Contains(tc.want, "unclassified") {
				if strings.Contains(output, "high/critical in latest "+strconv.Itoa(len(tc.rows))+" (open)") {
					t.Error("an unqualified count accompanied the incomplete result")
				}
				if !strings.Contains(frame.render(40, 0, monitorOptions{once: true}), "unclassified;") {
					t.Error("narrow view clipped the uncertainty qualifier")
				}
			}
		})
	}
}
