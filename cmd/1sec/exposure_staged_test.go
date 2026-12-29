package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func stagedArgs() []string {
	return []string{"--name", "sketch", "--scope", "npm", "--check", "--per-asset"}
}

func stagedBody(assets string, pages ...string) string {
	return fmt.Sprintf("{\"as_of\":%q,\"max_age\":\"1h\",\"assets\":%s,\"pages\":[%s]}", lookupTime, assets, strings.Join(pages, ","))
}

const stagedRoster = `[{"asset":"studio","expected_version":"2.0"},{"asset":"annex","expected_version":"1.9"}]`

func TestStagedRollout(t *testing.T) {
	studio := lookupItem("studio", "npm", "sketch", "2.0", false)
	annex := lookupItem("annex", "npm", "sketch", "1.9", false)
	pages := []string{lookupPage(0, 2, annex), lookupPage(1, 2, studio)}
	// A single expected version cannot represent both rollout groups.
	for _, version := range []string{"1.9", "2.0"} {
		args := lookupArgs()
		args[len(args)-1] = version
		err := runVersionLookup(append(args, "--check"), strings.NewReader(rolloutBody([]string{"studio", "annex"}, pages...)), io.Discard)
		if !errors.Is(err, errRolloutUnconfirmed) {
			t.Fatalf("common version %s: %v", version, err)
		}
	}
	var out bytes.Buffer
	err := runVersionLookup(stagedArgs(), strings.NewReader(stagedBody(stagedRoster, pages...)), &out)
	if err != nil || !strings.Contains(out.String(), "2 of 2 assets matched") || !strings.Contains(out.String(), "\"annex\"  expected \"1.9\"") {
		t.Fatalf("staged rollout: %v %s", err, out.String())
	}
}

func runStaged(t *testing.T, body string, exceptions, pass bool) rolloutCheck {
	t.Helper()
	args := append(stagedArgs(), "--json")
	if exceptions {
		args = append(args, "--exceptions")
	}
	var out bytes.Buffer
	err := runVersionLookup(args, strings.NewReader(body), &out)
	if (pass && err != nil) || (!pass && !errors.Is(err, errRolloutUnconfirmed)) {
		t.Fatalf("unexpected result: %v", err)
	}
	var result rolloutCheck
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || !result.PerAsset || result.Expected != "" || result.Satisfied != pass || result.ExceptionsOnly != exceptions {
		t.Fatalf("wrong rollout result: %v", err)
	}
	return result
}

func TestStagedRolloutVersionOwnership(t *testing.T) {
	item := func(label, v string) string { return lookupItem(label, "npm", "sketch", v, false) }
	a, b := item("studio", "2.0"), item("annex", "1.9")
	swapped := stagedBody(stagedRoster, lookupPage(0, 2, item("annex", "2.0"), item("studio", "1.9")))
	r := runStaged(t, swapped, true, false)
	if r.Matched != 0 || len(r.Assets) != 2 {
		t.Fatal("swapped assignments counted as matches")
	}
	for i, asset := range r.Assets {
		expected, observed := "2.0", "1.9"
		if i == 1 {
			expected, observed = observed, expected
		}
		if asset.Result != "different" || asset.Expected != expected || len(asset.DifferentVersions) != 1 || asset.DifferentVersions[0] != observed {
			t.Fatal(asset)
		}
	}
	complete := runStaged(t, stagedBody(stagedRoster, lookupPage(0, 2, b, a)), true, true)
	if complete.Matched != 2 || complete.ExpectedAssets != 2 || complete.Assets == nil || len(complete.Assets) != 0 {
		t.Fatal(complete)
	}
	gap := runStaged(t, stagedBody(stagedRoster, lookupPage(0, 3, b, a)), true, false)
	if gap.PageSequenceComplete || gap.Matched != 2 || len(gap.Assets) != 0 {
		t.Fatal(gap)
	}
	for _, tc := range []struct {
		name, want string
		entries    []string
	}{
		{"missing", "unconfirmed", nil},
		{"other scope", "unconfirmed", []string{lookupItem("annex", "cargo", "sketch", "1.9", false)}},
		{"mixed", "mixed", []string{b, item("annex", "2.0")}},
		{"exact string", "different", []string{item("annex", "1.9.0")}},
		{"unknown", "unknown", []string{b, item("annex", "")}},
		{"old", "stale", []string{b, strings.Replace(b, "09:00", "08:59", 1)}},
		{"stale", "stale", []string{lookupItem("annex", "npm", "sketch", "1.9", true)}},
		{"future", "time_conflict", []string{b, strings.Replace(b, "09:00", "11:00", 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := append([]string{a, a}, tc.entries...)
			got := runStaged(t, stagedBody(stagedRoster, lookupPage(0, len(entries), entries...)), true, false)
			if got.Matched != 1 || len(got.Assets) != 1 || got.Assets[0].Asset != "annex" || got.Assets[0].Expected != "1.9" || got.Assets[0].Result != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestStagedRolloutValidation(t *testing.T) {
	for _, args := range [][]string{
		{"--name", "sketch", "--per-asset", "--scope", "npm"},
		{"--name", "sketch", "--per-asset", "--check"},
		append(stagedArgs(), "--expect", "2.0"),
	} {
		if err := runVersionLookup(args, nil, io.Discard); err == nil {
			t.Fatal(args)
		}
	}
	const first = "{\"asset\":\"hidden\",\"expected_version\":\"1\"}"
	for i, roster := range []string{
		"null", "[]", "[null]", "[\"hidden\"]",
		"[" + first + ",\"other\"]", "[" + first + "," + first + "]",
		"[" + first + ",{\"asset\":\"next\"}]",
		"[" + first + ",{\"expected_version\":\"next\"}]",
		"[" + first + ",{\"asset\":\"hidden\",\"expected_version\":\"2\"}]",
		"[{\"asset\":\"hidden\",\"expected_version\":null}]",
		"[{\"asset\":\"hidden\",\"expected_version\":\" \"}]",
		"[{\"asset\":\"hidden\",\"expected_version\":1}]",
		"[{\"asset\":\"hidden\",\"expected_version\":\"1\",\"Expected_Version\":\"2\"}]",
		"[{\"asset\":\"hidden\",\"expected_version\":\"1\",\"extra\":\"hidden\"}]",
	} {
		var out bytes.Buffer
		data := stagedBody(roster, lookupPage(0, 0))
		err := runVersionLookup(stagedArgs(), strings.NewReader(data), &out)
		if err == nil || errors.Is(err, errRolloutUnconfirmed) || strings.Contains(err.Error(), "hidden") || out.Len() != 0 {
			t.Fatalf("invalid roster %d: %v", i, err)
		}
	}
	data := stagedBody(stagedRoster, lookupPage(0, 0))
	if err := runVersionLookup(append(lookupArgs(), "--check"), strings.NewReader(data), io.Discard); err == nil || errors.Is(err, errRolloutUnconfirmed) {
		t.Fatal("object roster accepted in single-version mode")
	}
	if err := runVersionLookup(stagedArgs(), strings.NewReader(data), lookupBrokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost output error", err)
	}
	if !strings.Contains(finderHelp("staged rollout", nil, nil), "--per-asset") {
		t.Fatal("missing help")
	}
}

func stagedInventory(n int) string {
	var roster, pages, rows []string
	for i := range n {
		id := fmt.Sprintf("sample-%04d", i)
		version := fmt.Sprintf("2.%d", i%4)
		roster = append(roster, fmt.Sprintf("{\"asset\":%q,\"expected_version\":%q}", id, version))
		rows = append(rows, lookupItem(id, "npm", "sketch", version, false))
		if len(rows) == 100 || i == n-1 {
			pages = append(pages, lookupPage(i+1-len(rows), n, rows...))
			rows = rows[:0]
		}
	}
	return stagedBody("["+strings.Join(roster, ",")+"]", pages...)
}

func TestStagedAssetLimit(t *testing.T) {
	got := runStaged(t, stagedInventory(4096), true, true)
	if got.Matched != 4096 || got.ExpectedAssets != 4096 || got.Pages != 41 || len(got.Assets) != 0 {
		t.Fatal("lost data at roster limit")
	}
	var out bytes.Buffer
	err := runVersionLookup(stagedArgs(), strings.NewReader(stagedInventory(4097)), &out)
	if err == nil || errors.Is(err, errRolloutUnconfirmed) || out.Len() != 0 {
		t.Fatal("accepted oversized roster")
	}
}

func BenchmarkStagedRolloutFourThousand(b *testing.B) {
	data := stagedInventory(4000)
	args := append(stagedArgs(), "--exceptions", "--json")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if err := runVersionLookup(args, strings.NewReader(data), io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}

func TestStagedRowsIndependent(t *testing.T) {
	a := lookupItem("studio", "npm", "sketch", "2.0", false)
	b := lookupItem("annex", "npm", "sketch", "1.9", false)
	// A missing version after a complete row stays unknown, even when
	// repeating the same asset. Other missing required fields fail the page.
	partial := strings.Replace(a, "\"version\":\"2.0\",", "", 1)
	result := runStaged(t, stagedBody(stagedRoster, lookupPage(0, 3, a, partial, b)), false, false)
	if len(result.Assets) != 2 || result.Assets[0].Unknown != 1 || result.Assets[0].Result != "unknown" || result.Matched != 1 {
		t.Fatal(result)
	}
	for _, field := range []string{"asset", "observed_at", "stale", "component"} {
		var row map[string]json.RawMessage
		if err := json.Unmarshal([]byte(b), &row); err != nil {
			t.Fatal(err)
		}
		delete(row, field)
		bad, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		last := lookupPage(1, 3, b, string(bad))
		body := stagedBody(stagedRoster, lookupPage(0, 3, a), last)
		for _, args := range [][]string{stagedArgs(), append(stagedArgs(), "--exceptions", "--json")} {
			var out bytes.Buffer
			err := runVersionLookup(args, strings.NewReader(body), &out)
			if err == nil || errors.Is(err, errRolloutUnconfirmed) || out.Len() != 0 {
				t.Fatalf("missing %s: %v, wrote %d bytes", field, err, out.Len())
			}
		}
	}
}
