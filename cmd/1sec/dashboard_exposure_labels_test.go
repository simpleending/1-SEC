package main

import (
	"context"
	"strings"
	"testing"
	"time"

	x "github.com/1sec-project/1sec/internal/exposure"
)

// Keep the findings page empty. These checks only need the two display records.
func TestExposureDeviceOpenEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, field, want string
		invalid           bool
	}{
		{"missing", "", "open count unknown", false},
		{"null", `,"open":null`, "open count unknown", false},
		{"zero", `,"open":0`, "0 open", false},
		{"reported", `,"open":1`, "1 open", false},
		{"negative", `,"open":-1`, "Incomplete device roster", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := strings.TrimSuffix(sampleExposure, "}") + `,"asset_total":2,"assets":[{"id":"orchard","name":"Studio","device_class":"Example","state":"fresh","observed_at":"2026-12-22T16:55:00Z"` + tc.field + `}]}`
			read := func(_ context.Context, path string) ([]byte, error) {
				if path == "/api/v1/exposure" {
					return []byte(snapshot), nil
				}
				return []byte(`{"state":"empty","total":0,"offset":0,"limit":5,"items":[]}`), nil
			}
			for _, full := range []bool{false, true} {
				lines, err := terminalInventory(t.Context(), read, exposurePageOptions{limit: 5}, full)
				out := strings.Join(lines, "\n")
				if (err != nil) != tc.invalid || !strings.Contains(out, tc.want) {
					t.Fatalf("full=%t: %v, %s", full, err, out)
				}
				if tc.invalid {
					continue
				}
				for _, part := range []string{"Devices 1 of 2", "Partial roster", "orchard (Studio) | Example | fresh | " + tc.want + " | age 5m", "No findings match"} {
					if !strings.Contains(out, part) {
						t.Errorf("missing %q in %q", part, out)
					}
				}
			}
		})
	}
}

func TestExposureFixLabels(t *testing.T) {
	for _, tc := range []struct {
		name, state, version, want, absent string
	}{
		{"empty", "", "", "Fix availability unknown.", "No published fix"},
		{"explicit unknown", x.FixUnknown, "", "Fix availability unknown.", "No published fix"},
		{"unknown state", "future-label", "", "Fix availability unknown.", "No published fix"},
		{"blank version", x.FixVersion, "\u2003 \t", "A fix is listed, but the version is missing.", "Vendor fixed version"},
		{"formatting only", x.FixVersion, "\x1b[31m\x1b[0m", "version is missing", "Vendor fixed version"},
		{"known", x.FixVersion, "  3.2b  ", "Vendor fixed version (installation unconfirmed): 3.2b", "unknown"},
		{"legacy", "", "3.2b", "Vendor fixed version (installation unconfirmed): 3.2b", "unknown"},
		{"no fix", x.FixNone, " ", "No published fix is recorded in this snapshot.", "Vendor fixed version"},
		{"inconsistent", x.FixNone, "3.2b", "both no known fix and version 3.2b", "Vendor fixed version"},
		{"mitigation", x.FixMitigation, "", "Vendor mitigation reported. Patch availability is unconfirmed.", "No published fix"},
		{"mitigation with version", x.FixMitigation, "3.2b", "Reported version (installation unconfirmed): 3.2b", "Vendor fixed version"},
		{"unconfirmed version", x.FixUnknown, "3.2b", "Fix availability unknown.\n  Reported version (installation unconfirmed): 3.2b", "Vendor fixed version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := x.Finding{FixState: tc.state, FixedVersion: tc.version}
			out := strings.Join(appendExposureFixLabels(nil, &f), "\n")
			if !strings.Contains(out, tc.want) || strings.Contains(out, tc.absent) || strings.ContainsAny(out, "\x1b\t") || strings.TrimRight(out, " ") != out {
				t.Fatalf("label %q, want %q without %q", out, tc.want, tc.absent)
			}
		})
	}
}

func TestExposureFixWarningOrder(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		f := x.Finding{FixedVersion: "3.2b", FixState: x.FixVersion, AdvisoryStale: mask&1 != 0, Conflict: mask&2 != 0, Disputed: mask&4 != 0}
		lines := appendExposureFixLabels([]string{"Example finding"}, &f)
		out := strings.Join(lines, "\n")
		if lines[0] != "Example finding" || !strings.HasSuffix(out, "installation unconfirmed): 3.2b") ||
			strings.Count(out, "Advisory data is stale.") != mask&1 ||
			strings.Count(out, "conflicting or disputed") != min(1, mask>>1) {
			t.Errorf("mask %d: %s", mask, out)
		}
		for _, width := range []int{20, 32, 40, 64, 80, 120} {
			for height := 3; height <= 24; height++ {
				rows := (exposureFrame{}).fit(lines, nil, width, height)
				if len(rows) >= height {
					t.Fatalf("height %d: %q", height, rows)
				}
				for _, row := range rows {
					if terminalCells(row) > width {
						t.Fatalf("width %d: %q", width, row)
					}
				}
				visible := strings.Join(strings.Fields(strings.Join(rows, " ")), " ")
				if strings.Contains(visible, "3.2b") && ((f.AdvisoryStale && !strings.Contains(visible, "is stale.")) || ((f.Disputed || f.Conflict) && !strings.Contains(visible, "conflicting or disputed"))) {
					t.Errorf("unqualified version at %dx%d: %q", width, height, rows)
				}
			}
		}
	}
}

func TestExposureAgeDurationLimit(t *testing.T) {
	stamp := time.Date(1700, 1, 1, 0, 0, 0, 0, time.UTC)
	last := stamp.Add(time.Duration(1<<63 - 1))
	beyond := last.Add(time.Nanosecond)
	if got := exposureAgeLabel(&last, &stamp); got != "age 106751d" {
		t.Errorf("at limit: %s", got)
	}
	if got := exposureAgeLabel(&beyond, &stamp); got != "age unknown" {
		t.Errorf("beyond limit: %s", got)
	}
}

func TestExposureWrapIndentedEvidence(t *testing.T) {
	input := "  Reported version 例示-12 | open count unknown"
	compact := func(s string) string { return strings.Join(strings.Fields(s), "") }
	for width := 4; width <= 120; width++ {
		rows := wrapExposureRows([]string{input}, width)
		for _, row := range rows {
			if terminalCells(row) > width || strings.TrimSpace(row) == "" {
				t.Errorf("width %d produced an empty or overflowing row %q", width, row)
			}
		}
		if compact(strings.Join(rows, "")) != compact(input) {
			t.Errorf("width %d lost text: %q", width, rows)
		}
	}
}
