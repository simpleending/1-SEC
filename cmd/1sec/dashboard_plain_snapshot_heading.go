package main

import "time"

// The timestamp identifies this report, not the age of its individual values.
// The plain renderer calls this only at widths of at least 32 cells.
func plainSnapshotHeading(heading string, at time.Time, width int) (first, second string) {
	stamp := "Report time unavailable"
	if !at.IsZero() {
		stamp = "Report: " + at.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	if len(heading)+2+len(stamp) > width {
		return heading, stamp
	}
	return consolePair(heading, stamp, width), ""
}
