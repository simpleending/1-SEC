package iot

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestFirmwareReceiptDoesNotRequireDigest(t *testing.T) {
	known := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	at := time.Now().UTC().Add(-time.Hour)
	fields := map[string]any{"vendor": "Example", "model": "Thermometer", "release_train": "standard", "firmware_version": "1.0"}
	for _, tc := range []struct {
		name     string
		supplied map[string]any
		want     core.InputState
		alert    string
	}{
		{"no digest", nil, core.InputReported, ""},
		{"empty digest", map[string]any{"firmware_hash": "", "expected_hash": known}, core.InputReported, ""},
		{"unavailable digest", map[string]any{"firmware_hash": []any{}, "expected_hash": known}, core.InputReported, ""},
		{"digest as number", map[string]any{"firmware_hash": 42, "expected_hash": "41"}, core.InputReported, "firmware_integrity"},
		{"digest supplied", map[string]any{"firmware_hash": known, "expected_hash": other}, core.InputReported, "firmware_integrity"},
		{"equal digests", map[string]any{"firmware_hash": known, "expected_hash": known}, core.InputReported, ""},
		{"inventory change", map[string]any{"firmware_version": "1.1"}, core.InputInconsistent, "firmware_inventory_difference"},
		{"missing version", map[string]any{"firmware_version": ""}, core.InputMissing, ""},
		{"expired", map[string]any{"observed_at": at.Add(-48 * time.Hour).Format(time.RFC3339)}, core.InputStale, ""},
		{"later field", map[string]any{"command": "", "action": "status", "operation": "previous image erased"}, core.InputReported, "firmware_erased"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cp, err := startConfigured(t, map[string]any{"firmware_expectations": map[string]any{"meter": fields}})
			if err != nil {
				t.Fatal(err)
			}
			e := core.NewSecurityEvent("fixture", "firmware_check", core.SeverityInfo, "Inventory receipt")
			e.ObservationOnly = true
			e.Details = maps.Clone(fields)
			e.Details["device_id"] = "meter"
			e.Details["observed_at"] = at.Format(time.RFC3339)
			maps.Copy(e.Details, tc.supplied)
			if err := s.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			if got := s.InputSummary(); got.Samples != 1 || got.Last != tc.want {
				t.Fatalf("receipt %+v, want %s", got, tc.want)
			}
			if tc.alert == "" {
				if cp.count() != 0 {
					t.Fatalf("unexpected alerts %v", cp.alertTitles())
				}
			} else if a := cp.last(); cp.count() != 1 || a == nil || a.Type != tc.alert || !a.ObservationOnly {
				t.Fatalf("want one observation of %s, got %v", tc.alert, cp.alertTitles())
			}
		})
	}
}

func TestFirmwareReportLabelsMatchDirectChecks(t *testing.T) {
	// The reference deliberately tests every field, including empty strings.
	keys := []string{"command", "action", "operation", "command_line"}
	labels := []any{nil, "", "normal status", "annual_update", "image_erased", "Firmware ERased", "replaced image", "size 0", "image size 0", "note: previous image wiped", "FLASH status", "café", "日報", false, 12, []string{"status"}}
	for _, size := range []int{0, 220, 244, 245, 246, 255, 256, 257, core.ShortText + 1} {
		labels = append(labels, strings.Repeat(" ", size)+"image erased")
	}
	for i, key := range keys {
		for j, value := range labels {
			t.Run(fmt.Sprintf("%s-%d", key, j), func(t *testing.T) {
				e := &core.SecurityEvent{ObservationOnly: true, Details: map[string]any{key: value}}
				if i != 0 {
					e.Details[keys[i-1]] = ""
				}
				want := ""
				for _, k := range keys {
					text, _ := core.ScanText(core.DetailText(e, k), core.ShortText)
					plain := plainWords(text)
					if erasesFirmware.MatchString(plain) || k == "command" && emptyFlash.MatchString(plain) {
						want = text
						break
					}
				}
				if got := erasedBy(e); got != want {
					t.Fatalf("selection changed for %s, case %d", key, j)
				}
			})
		}
	}
}
