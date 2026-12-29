package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func withRolloutStart(body, value string) string {
	return `{"observed_since":` + value + "," + body[1:]
}

func TestRolloutStartBoundary(t *testing.T) {
	item := lookupItem("studio", "npm", "sketch", "2.0", false)
	body := rolloutBody([]string{"studio"}, lookupPage(0, 1, item))

	for _, tc := range []struct {
		stamp string
		pass  bool
	}{
		{"2026-12-28T09:00:00Z", true},
		{"2026-12-28T09:00:00.000000001Z", false},
		{"2026-12-28T08:59:59.999999999Z", true},
		{"2026-12-28T11:00:00+02:00", true},
		{"2026-12-28T04:00:01-05:00", false},
		{lookupTime, false},
	} {
		doc := withRolloutStart(body, fmt.Sprintf("%q", tc.stamp))
		r := runRollout(t, doc, tc.pass)
		when, err := time.Parse(time.RFC3339, tc.stamp)
		if err != nil || r.ObservedSince == nil || !r.ObservedSince.Equal(when) {
			t.Fatal(tc.stamp, r.ObservedSince)
		}
		if !tc.pass && (r.Assets[0].Result != "before_window" || r.Assets[0].BeforeWindow != 1) {
			t.Fatal(tc.stamp, r.Assets[0])
		}
	}
	// Age and stale flags remain independent. An earlier start cannot rescue either.
	for _, row := range []string{strings.Replace(item, "09:00:00", "08:59:59", 1), strings.Replace(item, "false", "true", 1)} {
		doc := withRolloutStart(rolloutBody([]string{"studio"}, lookupPage(0, 1, row)), `"2026-12-28T08:00:00Z"`)
		if got := runRollout(t, doc, false).Assets[0].Result; got != "stale" {
			t.Fatal(got)
		}
	}
}

func TestRolloutStartOwnership(t *testing.T) {
	a := lookupItem("studio", "npm", "sketch", "2.0", false)
	b := lookupItem("annex", "npm", "sketch", "1.9", false)
	first := `{"asset":"studio","expected_version":"2.0","observed_since":"2026-12-28T09:30:00Z"}`
	second := `{"asset":"annex","expected_version":"1.9"}`
	for _, roster := range []string{"[" + first + "," + second + "]", "[" + second + "," + first + "]"} {
		for _, rows := range [][]string{{a, b}, {b, a}} {
			body := stagedBody(roster, lookupPage(0, 2, rows[0]), lookupPage(1, 2, rows[1]))
			r := runStaged(t, body, true, false)
			if r.Matched != 1 || len(r.Assets) != 1 || r.Assets[0].Asset != "studio" || r.Assets[0].Result != "before_window" {
				t.Fatal(r)
			}
			updated := strings.Replace(body, a, strings.Replace(a, "09:00:00Z", "09:30:00Z", 1), 1)
			runStaged(t, updated, false, true)

			// A plan-wide start still applies to assets without their own start.
			all := withRolloutStart(body, `"2026-12-28T09:15:00Z"`)
			if r := runStaged(t, all, false, false); r.Matched != 0 || len(r.Assets) != 2 {
				t.Fatal(r)
			}
		}
	}
	// A per-asset start cannot move the shared boundary back.
	doc := withRolloutStart(stagedBody("["+first+"]", lookupPage(0, 1, strings.Replace(a, "09:00:00", "09:30:00", 1))), `"2026-12-28T09:40:00Z"`)
	if got := runStaged(t, doc, true, false).Assets[0].Result; got != "before_window" {
		t.Fatal(got)
	}
}

func TestRolloutStartPlatformAndExceptions(t *testing.T) {
	early := savedPlatformRow("studio", "arm64", "spring", "2.0")
	current := strings.Replace(savedPlatformRow("studio", "amd64", "winter", "2.0"), "09:00:00", "09:45:00", 1)
	late := strings.Replace(early, "09:00:00", "09:30:00", 1)
	wrong := strings.Replace(early, `"version":"2.0"`, `"version":"PRIVATE"`, 1)
	doc := func(rows ...string) string {
		return withRolloutStart(stagedBody(platformRoster, lookupPage(0, len(rows), rows...)), `"2026-12-28T09:30:00Z"`)
	}
	for _, items := range [][]string{{early, current}, {current, early}, {wrong, current}} {
		r := runStaged(t, doc(items...), true, false)
		row := r.Assets[0]
		if row.Result != "before_window" || row.Same != 1 || row.Different != 0 || len(row.DifferentVersions) != 0 || row.RequiredPlatforms[0].ExpectedSeen || !row.RequiredPlatforms[1].ExpectedSeen {
			t.Fatal(row)
		}
		var out bytes.Buffer
		err := runVersionLookup(append(stagedArgs(), "--exceptions"), strings.NewReader(doc(items...)), &out)
		if !errors.Is(err, errRolloutUnconfirmed) || strings.Contains(out.String(), "PRIVATE") || !strings.Contains(out.String(), "2026-12-28T09:30:00Z") || !strings.Contains(out.String(), "before_window") || !strings.Contains(out.String(), `No timely match for arch "arm64"`) {
			t.Fatal(err, out.String())
		}
	}
	runStaged(t, doc(current, late), true, true)
	// A valid duplicate cannot erase evidence from before the window.
	runStaged(t, doc(current, late, early), true, false)
}

func TestRolloutStartInvalid(t *testing.T) {
	page := lookupPage(0, 1, lookupItem("studio", "npm", "sketch", "2.0", false))
	body := stagedBody(stagedRoster, page)
	for _, bad := range []string{"null", "false", "123", "[]", "{}", `""`, `"PRIVATE"`, `"2026-12-28"`, `"2026-12-28T09:00:00"`, `"2026-12-28T10:00:00.000000001Z"`, `"2026-12-28T09:00:00.0000000001Z"`, `"2026-12-28T09:00:00+24:00"`, `"2026-12-28T09:00:00+01:60"`, `"0001-01-01T00:00:00Z"`} {
		for _, doc := range []string{withRolloutStart(body, bad), strings.Replace(body, `"asset":"annex"`, `"asset":"annex","observed_since":`+bad, 1)} {
			var out bytes.Buffer
			err := runVersionLookup(append(stagedArgs(), "--json", "--exceptions"), strings.NewReader(doc), &out)
			if err == nil || errors.Is(err, errRolloutUnconfirmed) || out.Len() != 0 || !strings.Contains(err.Error(), "observed_since") || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatal(bad, err, out.String())
			}
		}
	}
}

func TestRolloutStartRepeatedWaves(t *testing.T) {
	// Same starts may be reused. An omitted start must remain absent.
	const early = `"2026-12-28T09:00:00Z"`
	const late = `"2026-12-28T09:00:00.000000001Z"`
	var roster, rows []string
	for i, stamp := range []string{late, late, "", early, early, late} {
		label := fmt.Sprintf("sample-%d", i)
		row := fmt.Sprintf(`{"asset":%q,"expected_version":"2.0"}`, label)
		if stamp != "" {
			row = withRolloutStart(row, stamp)
		}
		roster = append(roster, row)
		rows = append(rows, lookupItem(label, "npm", "sketch", "2.0", false))
	}
	data := stagedBody("["+strings.Join(roster, ",")+"]", lookupPage(0, len(rows), rows...))
	r := runStaged(t, withRolloutStart(data, early), false, false)
	if r.Matched != 3 || len(r.Assets) != 6 {
		t.Fatal(r.Matched)
	}
	for i, want := range []string{"before_window", "before_window", "same", "same", "same", "before_window"} {
		got := r.Assets[i]
		if got.Result != want || (got.ObservedSince == nil) != (i == 2) {
			t.Fatal(i, got)
		}
	}
	bad := strings.Replace(data, early, `"PRIVATE"`, 1)
	var out bytes.Buffer
	err := runVersionLookup(stagedArgs(), strings.NewReader(bad), &out)
	if err == nil || out.Len() > 0 || !strings.Contains(err.Error(), "position 4") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal(err)
	}
}

func BenchmarkStagedStartFourThousand(b *testing.B) {
	data := strings.ReplaceAll(stagedInventory(4000), `"expected_version"`, `"observed_since":"2026-12-28T09:00:00Z","expected_version"`)
	args := append(stagedArgs(), "--exceptions", "--json")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if err := runVersionLookup(args, strings.NewReader(data), io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRolloutStartAtLimit(t *testing.T) {
	data := strings.ReplaceAll(stagedInventory(4096), `"expected_version"`, `"observed_since":"2026-12-28T09:00:00Z","expected_version"`)
	r := runStaged(t, data, true, true)
	if r.Matched != 4096 || r.ExpectedAssets != 4096 || len(r.Assets) != 0 {
		t.Fatal(r.Matched)
	}
	late := strings.Replace(data, `"asset":"sample-4095","observed_since":"2026-12-28T09:00:00Z"`, `"asset":"sample-4095","observed_since":"2026-12-28T09:00:00.000000001Z"`, 1)
	miss := runStaged(t, late, true, false)
	if miss.Matched != 4095 || len(miss.Assets) != 1 || miss.Assets[0].Asset != "sample-4095" || miss.Assets[0].BeforeWindow != 1 {
		t.Fatal(miss.Matched)
	}
}
