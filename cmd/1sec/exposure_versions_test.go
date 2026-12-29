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

const lookupTime = "2026-12-28T10:00:00Z"

func lookupItem(asset, scope, name, version string, stale bool) string {
	return fmt.Sprintf(`{"asset":%q,"component":{"name":%q,"scope":%q,"version":%q,"arch":"arm64","release_train":"spring","source":"hidden-source"},"stale":%t,"observed_at":"2026-12-28T09:00:00Z","origin":"hidden-source","label":"hidden-label"}`, asset, name, scope, version, stale)
}
func lookupPage(offset, total int, items ...string) string {
	return fmt.Sprintf(`{"state":"ready","as_of":%q,"total":%d,"offset":%d,"limit":%d,"items":[%s]}`, lookupTime, total, offset, max(1, len(items)), strings.Join(items, ","))
}
func lookupArgs() []string { return []string{"--name", "sketch", "--scope", "npm", "--expect", "2.0"} }

func TestVersionLookupComparison(t *testing.T) {
	item := func(v string, stale bool) string { return lookupItem("studio", "npm", "sketch", v, stale) }
	data := lookupPage(0, 9, item("2.0", false), item("2.0.0", false), item("", false), item("2.0", true), item("1.0", true),
		strings.Replace(item("2.0", false), "09:00", "11:00", 1), lookupItem("other", "cargo", "sketch", "2.0", false),
		lookupItem("other", "npm", "Sketch", "2.0", false), lookupItem("other", "npm", "sketchbook", "2.0", false))
	var got bytes.Buffer
	if err := runVersionLookup(append(lookupArgs(), "--json"), strings.NewReader(data), &got); err != nil {
		t.Fatal(err)
	}
	var q versionLookup
	if err := json.Unmarshal(got.Bytes(), &q); err != nil {
		t.Fatal(err)
	}
	if len(q.Pages) != 1 || q.Pages[0].Rows != 9 || q.Pages[0].Partial || len(q.Pages[0].Matches) != 6 {
		t.Fatal(got.String())
	}
	for i, result := range []string{"same", "different", "unknown", "stale", "stale", "time_conflict"} {
		m := q.Pages[0].Matches[i]
		if m.Result != result || m.Scope != "npm" || m.Arch != "arm64" || m.Train != "spring" || m.Asset != "studio" {
			t.Fatal(m)
		}
	}
	if strings.Contains(got.String(), "hidden") || strings.Contains(got.String(), "other") {
		t.Fatal("unselected fields disclosed")
	}
}

func TestVersionLookupSeparatePages(t *testing.T) {
	a := lookupPage(1, 3, lookupItem("studio", "npm", "sketch", "1.0", false))
	b := lookupPage(0, 1, lookupItem("studio", "cargo", "sketch", "2.0", false))
	c := strings.Replace(lookupPage(0, 0), `"ready"`, `"empty"`, 1)
	var got bytes.Buffer
	if err := runVersionLookup([]string{"--name", "sketch"}, strings.NewReader("["+a+","+b+","+c+"]"), &got); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"Page 1", "Page 2", "Page 3", "1 of 3 rows", "offset 1", "partial page", `scope="npm"`, `scope="cargo"`, "No matching record on this page.", "No live state checked"} {
		if !strings.Contains(got.String(), part) {
			t.Fatalf("missing %q: %s", part, got.String())
		}
	}
	if strings.Count(got.String(), "reported") != 2 || strings.Contains(got.String(), "hidden") {
		t.Fatal(got.String())
	}
	got.Reset()
	if err := runVersionLookup(append(lookupArgs(), "--json"), strings.NewReader(b), &got); err != nil || !strings.Contains(got.String(), `"matches":[]`) {
		t.Fatal(err, got.String())
	}
}

func TestVersionLookupInvalidInput(t *testing.T) {
	item := lookupItem("studio", "npm", "sketch", "2.0", false)
	ok := lookupPage(0, 1, item)
	repl := func(old, val string) string {
		if !strings.Contains(ok, old) {
			t.Fatal("bad fixture", old)
		}
		return strings.Replace(ok, old, val, 1)
	}
	for i, data := range []string{
		"", " ", "null", "[]", ok + ok, "[" + ok + ",{}]", "[" + strings.Repeat(ok+",", versionPageLimit) + ok + "]",
		strings.Repeat(" ", versionInputBytes+1), string([]byte{0xff}), repl(`"total":1`, `"total":0`),
		repl(`"offset":0`, `"offset":2`), repl(`"limit":1`, `"limit":201`), repl(`"stale":false`, `"stale":null`),
		repl(`"scope":"npm"`, `"scope":"npm","Scope":"cargo"`), repl(`"state":"ready"`, `"state":"empty"`),
		repl("studio", `private\u001b[1m`), repl("studio", `private\u202e`), repl("studio", `private\ud800`),
		repl("observed_at", "no_time"), repl("component", "finding"), repl("as_of", "other"), repl("offset", "other"),
		repl(item, ""), repl(item, item+","+item), repl("items", "private-label"),
	} {
		var out bytes.Buffer
		err := runVersionLookup(lookupArgs(), strings.NewReader(data), &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private") {
			t.Errorf("case %d, partial or invalid output: %v", i, err)
		}
	}
}

type lookupBrokenWriter struct{}

func (lookupBrokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestVersionLookupArgsAndIO(t *testing.T) {
	for _, args := range [][]string{nil, {"--name", " "}, {"--name", "sketch", "--expect", "1.0"}, {"--name", "sketch", "--scope", ""}, {"--name", "sketch", "--host", "private-text"}, {"--name", "sketch", "extra"}} {
		if err := runVersionLookup(args, nil, io.Discard); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("unexpected arguments reached input")
		}
	}
	for _, args := range [][]string{lookupArgs(), append(lookupArgs(), "--json")} {
		if err := runVersionLookup(args, strings.NewReader(lookupPage(0, 0)), lookupBrokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("lost output failure", err)
		}
	}
}

func TestVersionLookupFinder(t *testing.T) {
	for _, term := range []string{"package versions", "software inventory", "exposure versions"} {
		if !strings.Contains(finderHelp(term, nil, nil), "1sec exposure versions") {
			t.Fatal(term)
		}
	}
}

func BenchmarkSavedVersionLookup(b *testing.B) {
	rows := make([]string, 100)
	for i := range rows {
		rows[i] = lookupItem(fmt.Sprintf("label-%d", i), "npm", "sketch", "2.0", false)
	}
	page := lookupPage(0, len(rows), rows...)
	data := "[" + strings.Repeat(page+",", 99) + page + "]"
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if err := runVersionLookup(append(lookupArgs(), "--json"), strings.NewReader(data), io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}
