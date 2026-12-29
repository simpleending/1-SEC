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

func rolloutBody(labels []string, pages ...string) string {
	b, _ := json.Marshal(labels)
	return fmt.Sprintf(`{"as_of":%q,"max_age":"1h","assets":%s,"pages":[%s]}`, lookupTime, b, strings.Join(pages, ","))
}

func runRollout(t *testing.T, body string, wantPass bool) rolloutCheck {
	t.Helper()
	var out bytes.Buffer
	err := runVersionLookup(append(lookupArgs(), "--check", "--json"), strings.NewReader(body), &out)
	if (wantPass && err != nil) || (!wantPass && !errors.Is(err, errRolloutUnconfirmed)) {
		t.Fatalf("unexpected result %v", err)
	}
	var r rolloutCheck
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Satisfied != wantPass {
		t.Fatal("unexpected JSON", err, out.String())
	}
	return r
}

func TestRolloutFiveAssets(t *testing.T) {
	labels := []string{"studio", "gallery", "loft", "archive", "annex"}
	var items []string
	for _, label := range labels[:4] {
		items = append(items, lookupItem(label, "npm", "sketch", "2.0", false))
	}
	items = append(items, items[0], lookupItem("annex", "cargo", "sketch", "2.0", false), lookupItem("outside-private", "npm", "sketch", "1.0", false))
	pages := []string{lookupPage(0, len(items), items[:3]...), lookupPage(3, len(items), items[3:]...)}
	body := rolloutBody(labels, pages...)
	r := runRollout(t, body, false)
	if !r.PageSequenceComplete || r.Matched != 4 || len(r.Assets) != 5 || r.Assets[0].Same != 2 || r.Assets[4].Result != "unconfirmed" {
		t.Fatal(r)
	}
	var out bytes.Buffer
	err := runVersionLookup(append(lookupArgs(), "--check"), strings.NewReader(body), &out)
	if !errors.Is(err, errRolloutUnconfirmed) || !strings.Contains(out.String(), "4 of 5") || !strings.Contains(out.String(), `unconfirmed   "annex"`) || strings.Contains(out.String(), "private") {
		t.Fatal(err, out.String())
	}
	items = append(items, lookupItem("annex", "npm", "sketch", "2.0", false))
	r = runRollout(t, rolloutBody(labels, lookupPage(0, len(items), items[:4]...), lookupPage(4, len(items), items[4:]...)), true)
	if r.Matched != 5 || r.Pages != 2 {
		t.Fatal(r)
	}
}

func TestRolloutConservativeEvidence(t *testing.T) {
	item := func(v string, stale bool) string { return lookupItem("a", "npm", "sketch", v, stale) }
	good := item("2.0", false)
	for _, tc := range []struct{ row, want string }{
		{good, "same"}, {item("2.0.0", false), "mixed"}, {item("", false), "unknown"},
		{item("2.0", true), "stale"},
		{strings.Replace(good, "09:00:00", "08:59:59.999999999", 1), "stale"},
		{strings.Replace(good, "09:00:00", "10:00:00.000000001", 1), "time_conflict"},
	} {
		for _, ab := range [][]string{{good, tc.row}, {tc.row, good}} {
			r := runRollout(t, rolloutBody([]string{"a"}, lookupPage(0, 2, ab...)), tc.want == "same")
			if r.Assets[0].Result != tc.want {
				t.Fatal(tc.want, r)
			}
		}
	}
	one := func(row string) string { return rolloutBody([]string{"a"}, lookupPage(0, 1, row)) }
	if r := runRollout(t, one(item("1", false)), false); r.Assets[0].Result != "different" {
		t.Fatal(r)
	}
	// Change only the reference time. A fresh record at export can be too old later.
	if r := runRollout(t, strings.Replace(one(good), lookupTime, "2026-12-28T10:01:00Z", 1), false); r.Assets[0].Stale != 1 {
		t.Fatal(r)
	}
	if r := runRollout(t, strings.Replace(one(good), lookupTime, "2026-12-28T09:59:59Z", 1), false); !r.TimeConflict || r.Assets[0].TimeConflict != 1 {
		t.Fatal(r)
	}
	if r := runRollout(t, rolloutBody([]string{"a"}, lookupPage(0, 0)), false); r.Assets[0].Result != "unconfirmed" {
		t.Fatal(r)
	}
}

func TestRolloutPageSequence(t *testing.T) {
	a := lookupItem("a", "npm", "sketch", "2.0", false)
	first := lookupPage(0, 2, a)
	last := lookupPage(1, 2, a)
	for _, pages := range [][]string{
		{first}, {last}, {last, first}, {first, first}, {first, lookupPage(1, 3, a)},
		{lookupPage(0, 3, a), lookupPage(2, 3, a)}, {first, last, lookupPage(2, 2)},
	} {
		r := runRollout(t, rolloutBody([]string{"a"}, pages...), false)
		if r.PageSequenceComplete || r.Matched != 1 {
			t.Fatal(r)
		}
	}
}

func TestRolloutBoundsAndErrors(t *testing.T) {
	item := lookupItem("a", "npm", "sketch", "2.0", false)
	p := lookupPage(0, 1, item)
	ok := rolloutBody([]string{"a"}, p)
	labels := make([]string, 4097)
	for i := range labels {
		labels[i] = fmt.Sprintf("entry-%d", i)
	}
	if got := runRollout(t, rolloutBody(labels[:4096], p), false); len(got.Assets) != 4096 {
		t.Fatal("asset boundary")
	}
	for i, b := range []string{
		p, rolloutBody(labels, p), rolloutBody(nil, p), rolloutBody([]string{}, p), rolloutBody([]string{"a"}),
		rolloutBody([]string{"private", "private"}, p), rolloutBody([]string{" "}, p),
		rolloutBody([]string{"private\nname"}, p), rolloutBody([]string{"a"}, p, "{}"),
		strings.Replace(ok, "1h", "0s", 1), strings.Replace(ok, "1h", "-5h", 1), strings.Replace(ok, "1h", "private", 1),
		strings.Replace(ok, lookupTime, "private", 1), strings.Replace(ok, `"assets"`, `"private":[],"assets"`, 1),
		strings.Replace(ok, `"assets"`, `"Assets":[],"assets"`, 1), strings.Replace(ok, `"pages":`, `"pages":null,"x":`, 1),
	} {
		var out bytes.Buffer
		err := runVersionLookup(append(lookupArgs(), "--check"), strings.NewReader(b), &out)
		if err == nil || errors.Is(err, errRolloutUnconfirmed) || out.Len() != 0 || strings.Contains(err.Error(), "private") {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	if err := runVersionLookup([]string{"--name", "sketch", "--check"}, nil, io.Discard); err == nil {
		t.Fatal("missing comparison accepted")
	}
	for _, args := range [][]string{append(lookupArgs(), "--check"), append(lookupArgs(), "--check", "--json")} {
		if err := runVersionLookup(args, strings.NewReader(ok), lookupBrokenWriter{}); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("lost output failure", err)
		}
	}
}

func rolloutLarge() string {
	var labels, pages []string
	for i := range 40 {
		items := make([]string, 100)
		for j := range items {
			id := fmt.Sprintf("unit-%04d", i*100+j)
			labels = append(labels, id)
			items[j] = lookupItem(id, "npm", "sketch", "2.0", false)
		}
		pages = append(pages, lookupPage(i*100, 4000, items...))
	}
	return rolloutBody(labels, pages...)
}

func TestRolloutFourThousandAssets(t *testing.T) {
	r := runRollout(t, rolloutLarge(), true)
	if r.Matched != 4000 || len(r.Assets) != 4000 || r.Pages != 40 || !r.PageSequenceComplete {
		t.Fatal("lost rows or pages")
	}
}

func BenchmarkRolloutFourThousand(b *testing.B) {
	data := rolloutLarge()
	args := append(lookupArgs(), "--check", "--json")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if err := runVersionLookup(args, strings.NewReader(data), io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRolloutLiteralLabels(t *testing.T) {
	labels := []string{"Studio, A", "studio, a"}
	body := rolloutBody(labels, lookupPage(0, 1, lookupItem(labels[0], "npm", "sketch", "2.0", false)))
	got := runRollout(t, body, false)
	if got.Matched != 1 || got.Assets[1].Result != "unconfirmed" {
		t.Fatal(got)
	}
	var out bytes.Buffer
	if err := runVersionLookup(append(lookupArgs(), "--check"), strings.NewReader(rolloutBody(labels[:1], lookupPage(0, 1, lookupItem(labels[0], "npm", "sketch", "2.0", false)))), &out); err != nil || !strings.Contains(out.String(), "All expected labels match") {
		t.Fatal(err, out.String())
	}
}
