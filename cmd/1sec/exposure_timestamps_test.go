package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSavedInventoryTimestamps(t *testing.T) {
	const observed = "2026-12-28T09:00:00Z"
	item := lookupItem("studio", "npm", "sketch", "2.0", false)
	first := lookupPage(0, 2, item)
	last := lookupPage(1, 2, item)
	label := []string{"studio"}
	check := func(t *testing.T, doc string, plan bool, field string) {
		t.Helper()
		for _, jsonOut := range []bool{false, true} {
			args := lookupArgs()
			if plan {
				args = append(args, "--check", "--exceptions")
			}
			if jsonOut {
				args = append(args, "--json")
			}
			var out bytes.Buffer
			err := runVersionLookup(args, strings.NewReader(doc), &out)
			if !errors.Is(err, errInventoryTime) || out.Len() != 0 || !strings.Contains(err.Error(), field) ||
				strings.Contains(err.Error(), "PRIVATE") {
				t.Errorf("want invalid input without output, got err=%v, %d bytes", err, out.Len())
			}
		}
	}
	for name, stamp := range map[string]string{
		"excess_precision": "2026-12-28T10:00:00.0000000001Z",
		"hour":             "2026-12-28T9:00:00Z",
		"comma":            "2026-12-28T10:00:00,0Z",
		"offset_hour":      "2026-12-29T10:00:00+24:00",
		"offset_minute":    "2026-12-28T11:00:00+00:60",
		"offset_fraction":  "2026-12-28T11:00:00.0000000001+01:00",
		"date":             "2026-02-29T10:00:00Z",
		"zero":             "0001-01-01T00:00:00Z",
		"invalid":          "PRIVATE",
	} {
		t.Run(name, func(t *testing.T) {
			check(t, strings.Replace(rolloutBody(label, first, last), lookupTime, stamp, 1), true, "plan as_of")
			for i, page := range []string{
				strings.Replace(last, lookupTime, stamp, 1),
				strings.Replace(last, observed, stamp, 1),
				strings.Replace(strings.Replace(last, observed, stamp, 1), "sketch", "other", 1),
			} {
				field := "component page 2: as_of"
				if i != 0 {
					field = "component page 2: row 1 observed_at"
				}
				check(t, "["+first+","+page+"]", false, field)
				check(t, rolloutBody(label, first, page), true, field)
			}
		})
	}
}

func TestSavedInventoryTimeBoundaries(t *testing.T) {
	const observed = "2026-12-28T09:00:00Z"
	item := lookupItem("studio", "npm", "sketch", "2.0", false)
	doc := rolloutBody([]string{"studio"}, lookupPage(0, 1, item))
	for _, stamp := range []string{
		"2026-12-28T09:00:00.0Z", "2026-12-28T09:00:00.000000001Z",
		"2026-12-28T10:00:00Z", "2026-12-28T10:15:00+01:15",
		"2026-12-27T09:01:00-23:59", "2026-12-29T08:59:00+23:59",
	} {
		runRollout(t, strings.Replace(doc, observed, stamp, 1), true)
	}
	for stamp, want := range map[string]string{
		"2026-12-28T08:59:59.999999999Z": "stale",
		"2026-12-28T10:00:00.000000001Z": "time_conflict",
	} {
		r := runRollout(t, strings.Replace(doc, observed, stamp, 1), false)
		if r.Assets[0].Result != want {
			t.Fatalf("%s: got %s", stamp, r.Assets[0].Result)
		}
	}
	// The same instant can have three different local representations.
	aligned := strings.Replace(doc, lookupTime, "2026-12-28T05:00:00.123456789-05:00", 1)
	aligned = strings.Replace(aligned, lookupTime, "2026-12-28T11:00:00.123456789+01:00", 1)
	aligned = strings.Replace(aligned, observed, "2026-12-28T10:00:00.123456789Z", 1)
	r := runRollout(t, aligned, true)
	if r.AsOf.UTC().Format(time.RFC3339Nano) != "2026-12-28T10:00:00.123456789Z" {
		t.Fatal(r.AsOf)
	}
}
