package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestRolloutExceptions(t *testing.T) {
	item := func(asset, version string) string { return lookupItem(asset, "npm", "sketch", version, false) }
	future := strings.Replace(item("clock", "future-only"), "09:00", "11:00", 1)
	old := strings.Replace(item("old", "expired-only"), "09:00", "08:30", 1)
	rows := []string{
		item("matched", "2.0"), item("both", "2.0"), item("both", "3.0"), item("both", "1.0"),
		item("both", "3.0"), lookupItem("both", "npm", "sketch", "stale-only", true),
		item("clock", "2.0"), future, item("unknown", ""), old, item("different", "2.0.0"),
		item("outside", "outside-only"), lookupItem("absent", "cargo", "sketch", "wrong-scope", false),
	}
	labels := []string{"absent", "matched", "both", "unknown", "clock", "old", "different"}
	body := rolloutBody(labels, lookupPage(0, len(rows), rows[:4]...), lookupPage(4, len(rows), rows[4:]...))
	args := append(lookupArgs(), "--check", "--exceptions")
	var out bytes.Buffer
	if err := runVersionLookup(append(args, "--json"), strings.NewReader(body), &out); !errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal(err)
	}
	var got rolloutCheck
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Satisfied || !got.ExceptionsOnly || got.ExpectedAssets != 7 || got.Matched != 1 || len(got.Assets) != 6 || !got.PageSequenceComplete {
		t.Fatal(got)
	}
	for i, want := range []string{"unconfirmed", "mixed", "unknown", "time_conflict", "stale", "different"} {
		if got.Assets[i].Result != want || got.Assets[i].Asset == "matched" {
			t.Fatalf("row %d: %+v", i, got.Assets[i])
		}
	}
	if a := got.Assets[1]; a.Asset != "both" || a.Different != 3 || a.Stale != 1 || !slices.Equal(a.DifferentVersions, []string{"1.0", "3.0"}) {
		t.Fatal(a)
	}
	if !slices.Equal(got.Assets[5].DifferentVersions, []string{"2.0.0"}) {
		t.Fatal(got.Assets[5])
	}
	var text bytes.Buffer
	if err := runVersionLookup(args, strings.NewReader(body), &text); !errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal(err)
	}
	for _, s := range []string{"1 of 7 assets matched", "confirmed match: 6", "Other versions [\"1.0\" \"3.0\"]", "Rollout unconfirmed"} {
		if !strings.Contains(text.String(), s) {
			t.Fatal(text.String())
		}
	}
	for _, s := range []string{"\"matched\"", "future-only", "expired-only", "stale-only", "outside-only", "wrong-scope", "hidden-source"} {
		if strings.Contains(text.String(), s) || strings.Contains(out.String(), s) {
			t.Fatalf("unexpected %s", s)
		}
	}
	// Unfiltered output keeps the original schema and omits version details.
	out.Reset()
	if err := runVersionLookup(append(lookupArgs(), "--check", "--json"), strings.NewReader(body), &out); !errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\"matched\"") || strings.Contains(out.String(), "exceptions_only") || strings.Contains(out.String(), "expected_assets") || strings.Contains(out.String(), "different_versions") {
		t.Fatal(out.String())
	}
}

func TestRolloutEmptyExceptions(t *testing.T) {
	item := lookupItem("studio", "npm", "sketch", "2.0", false)
	first := lookupPage(0, 2, item)
	later := strings.Replace(lookupPage(1, 2, lookupItem("extra", "npm", "sketch", "2.0", false)), lookupTime, "2026-12-28T11:00:00Z", 1)
	for _, tc := range []struct {
		pages   []string
		message string
		ok      bool
	}{
		{[]string{lookupPage(0, 1, item)}, "All expected labels match", true},
		{[]string{first}, "Incomplete page sequence", false},
		{[]string{first, later}, "A page is later", false},
	} {
		body := rolloutBody([]string{"studio"}, tc.pages...)
		for _, jsonMode := range []bool{true, false} {
			args := append(lookupArgs(), "--check", "--exceptions")
			if jsonMode {
				args = append(args, "--json")
			}
			var out bytes.Buffer
			err := runVersionLookup(args, strings.NewReader(body), &out)
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, errRolloutUnconfirmed) {
				t.Fatal(err)
			}
			if jsonMode {
				var result rolloutCheck
				if json.Unmarshal(out.Bytes(), &result) != nil || result.Assets == nil || len(result.Assets) != 0 || result.Matched != 1 || result.ExpectedAssets != 1 || result.Satisfied != tc.ok {
					t.Fatal(out.String())
				}
			} else if !strings.Contains(out.String(), tc.message) || !strings.Contains(out.String(), "1 of 1") || strings.Contains(out.String(), "studio") {
				t.Fatal(out.String())
			}
		}
	}
}

func TestRolloutExceptionOutputErrors(t *testing.T) {
	if err := runVersionLookup(append(lookupArgs(), "--exceptions"), nil, io.Discard); err == nil || !strings.Contains(err.Error(), "--check") {
		t.Fatal(err)
	}
	body := rolloutBody([]string{"annex"}, lookupPage(0, 0))
	args := append(lookupArgs(), "--check", "--exceptions")
	for _, flags := range [][]string{args, append(args, "--json")} {
		if err := runVersionLookup(flags, strings.NewReader(body), lookupBrokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	}
	for _, term := range []string{"rollout", "rollout exceptions", "version exceptions"} {
		help := finderHelp(term, nil, nil)
		if !strings.Contains(help, "--check") || !strings.Contains(help, "--exceptions") {
			t.Fatal(term, help)
		}
	}
}

func TestRolloutOneExceptionInFourThousand(t *testing.T) {
	body := strings.Replace(rolloutLarge(), "\"version\":\"2.0\"", "\"version\":\"1.0\"", 1)
	var out bytes.Buffer
	err := runVersionLookup(append(lookupArgs(), "--check", "--exceptions", "--json"), strings.NewReader(body), &out)
	if !errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal(err)
	}
	var r rolloutCheck
	if json.Unmarshal(out.Bytes(), &r) != nil || r.Matched != 3999 || r.ExpectedAssets != 4000 || len(r.Assets) != 1 || r.Assets[0].Asset != "unit-0000" || r.Assets[0].Result != "different" {
		t.Fatal("exception lost or duplicated")
	}
}

func TestRolloutVersionPreview(t *testing.T) {
	var rows []string
	for _, v := range []string{"D", "B", "E", "A", "B", "C"} {
		rows = append(rows, lookupItem("sample", "npm", "sketch", v, false))
	}
	data := rolloutBody([]string{"sample"}, lookupPage(0, len(rows), rows...))
	args := append(lookupArgs(), "--check", "--exceptions")
	var text, machine bytes.Buffer
	if err := runVersionLookup(args, strings.NewReader(data), &text); !errors.Is(err, errRolloutUnconfirmed) || !strings.Contains(text.String(), "[\"A\" \"B\" \"C\"] (+2 more in --json)") {
		t.Fatal(err, text.String())
	}
	if err := runVersionLookup(append(args, "--json"), strings.NewReader(data), &machine); !errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal(err)
	}
	var r rolloutCheck
	if json.Unmarshal(machine.Bytes(), &r) != nil || len(r.Assets) != 1 || !slices.Equal(r.Assets[0].DifferentVersions, []string{"A", "B", "C", "D", "E"}) {
		t.Fatal(machine.String())
	}
}
