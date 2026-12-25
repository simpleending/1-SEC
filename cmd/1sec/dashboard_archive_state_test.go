package main

import (
	"errors"
	"strings"
	"testing"
)

func TestArchiveReportedStateInFullDashboard(t *testing.T) {
	const note = "Reported process totals; these do not show whether writes are occurring now."
	const unknown = "Archive configuration: unknown"
	const unavailable = "Archive status unavailable"
	cases := []struct {
		name, body string
		readFailed bool
		want, omit []string
	}{
		{"disabled", `{"enabled":false,"status":"disabled"}`, false, []string{"Archive configuration: reported disabled"}, []string{note, "Archive process:"}},
		{"running", `{"enabled":true,"running":true,"events_archived":0,"bytes_written":0,"current_file":"fixture.ndjson"}`, false, []string{"Archive configuration: reported enabled", "Archive process: reported running", note, "events:0  alerts:unknown", "0 B logical", "fixture.ndjson"}, nil},
		{"running before first file", `{"enabled":true,"running":true,"current_file":".","events_archived":0}`, false, []string{"Archive process: reported running", "events:0", note}, []string{"Reported file:"}},
		{"stopped with previous totals", `{"enabled":true,"running":false,"events_archived":17,"bytes_written":2048}`, false, []string{"Archive process: reported not running", note, "events:17  alerts:unknown", "2.0 KiB logical"}, []string{"Archive process: reported running"}},
		{"running missing", `{"enabled":true,"events_archived":0}`, false, []string{"Archive process: unknown", "events:0"}, []string{"reported not running"}},
		{"running ill typed", `{"enabled":true,"running":"false","events_archived":3}`, false, []string{"Archive process: unknown", "events:3"}, []string{"reported not running"}},
		{"bad counter does not erase state or adjacent count", `{"enabled":true,"running":false,"events_archived":"0","alerts_archived":7,"responses_archived":-2,"bytes_written":null,"write_failures":0.5}`, false, []string{"reported not running", "events:unknown  alerts:7  responses:unknown", "unknown logical", "write failures:unknown"}, nil},
		{"disabled and running disagree", `{"enabled":false,"running":true,"current_file":"PRIVATE_FIXTURE"}`, false, []string{"Archive status unknown (conflicting configuration and process state)"}, []string{note, "reported disabled", "reported running"}},
		{"no enabled declaration", `{"status":"disabled","running":false}`, false, []string{unknown}, []string{"reported disabled", note}},
		{"enabled ill typed", `{"enabled":"yes","running":true}`, false, []string{unknown}, []string{"reported enabled", "reported running", note}},
		{"malformed response", "{", false, []string{"Archive status unreadable"}, []string{note, "reported disabled"}},
		{"null response", "null", false, []string{"Archive status unreadable"}, []string{note, "reported disabled"}},
		{"unavailable supersedes bytes", `{"enabled":true,"running":true}`, true, []string{unavailable}, []string{"reported enabled", "reported running", note}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			archiveReads := 0
			renderDashboardDetails(&out, monitorStatus{}, func(path string) ([]byte, error) {
				if path != "/api/v1/archive/status" {
					return nil, errors.New("no fictional snapshot")
				}
				archiveReads++
				if tc.readFailed {
					return []byte(tc.body), errors.New("PRIVATE_FIXTURE")
				}
				return []byte(tc.body), nil
			})
			if archiveReads != 1 {
				t.Fatalf("archive status reads = %d; want 1", archiveReads)
			}
			got := out.String()
			for _, word := range tc.want {
				if !strings.Contains(got, word) {
					t.Errorf("archive report missing %q", word)
				}
			}
			for _, word := range append(tc.omit, "PRIVATE_FIXTURE") {
				if strings.Contains(got, word) {
					t.Errorf("unexpected archive report text %q", word)
				}
			}
		})
	}
}
