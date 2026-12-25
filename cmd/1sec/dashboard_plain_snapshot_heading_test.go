package main

import (
	"strings"
	"testing"
	"time"
)

func TestPlainSnapshotHeadingDistinguishesDaysInUTC(t *testing.T) {
	// One local calendar day ahead of the reported UTC day.
	zone := time.FixedZone("fixture", 7*60*60)
	for _, tc := range []struct {
		day  int
		want string
	}{
		{1, "Report: 2025-12-31 22:06:07 UTC"},
		{2, "Report: 2026-01-01 22:06:07 UTC"},
	} {
		at := time.Date(2026, time.January, tc.day, 5, 6, 7, 0, zone)
		heading := "1-SEC / MONITOR"
		fit := len(heading) + 2 + len(tc.want)
		for _, width := range []int{32, fit - 1, fit, 79} {
			first, second := plainSnapshotHeading(heading, at, width)
			if len(first) > width || len(second) > width {
				t.Fatalf("over width %d: %q %q", width, first, second)
			}
			if width < fit {
				if first != heading || second != tc.want {
					t.Fatalf("width %d: want entire separate timestamp, got %q %q", width, first, second)
				}
			} else if first != heading+strings.Repeat(" ", width-len(heading)-len(tc.want))+tc.want || second != "" {
				t.Fatalf("width %d: bad combined heading %q %q", width, first, second)
			}
		}
	}
}

func TestPlainSnapshotHeadingWithoutTime(t *testing.T) {
	for _, width := range []int{32, 79} {
		a, b := plainSnapshotHeading("1-SEC / MONITOR", time.Time{}, width)
		s := a + b
		if strings.Count(s, "Report time unavailable") != 1 || strings.Contains(s, "0001") ||
			len(a) > width || len(b) > width {
			t.Fatalf("width %d: %q %q", width, a, b)
		}
	}
}
