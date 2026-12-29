package main

import (
	"strings"
	"testing"
)

func TestSavedPageMatchesIndependent(t *testing.T) {
	// A full page, an empty selection, and two differently sized selections
	// must retain their own records even when a later page fills the buffer.
	makePage := func(version string, count int) string {
		rows := make([]string, count)
		for i := range rows {
			rows[i] = lookupItem("studio", "npm", "sketch", version, false)
		}
		return lookupPage(0, count, rows...)
	}
	unselected := lookupPage(0, 1, lookupItem("studio", "npm", "other", "1", false))
	pages := []string{makePage("1", versionRowLimit), unselected, makePage("2", 1), makePage("3", versionRowLimit)}
	q := versionLookup{Name: "sketch"}
	if err := q.readPages([]byte("["+strings.Join(pages, ",")+"]"), nil); err != nil {
		t.Fatal(err)
	}
	if len(q.Pages) != len(pages) {
		t.Fatal(len(q.Pages))
	}
	for i, n := range []int{versionRowLimit, 0, 1, versionRowLimit} {
		matches := q.Pages[i].Matches
		if matches == nil || len(matches) != n {
			t.Fatalf("page %d has %d matches, expected an array of %d", i, len(matches), n)
		}
		for _, m := range matches {
			if m.Version != []string{"1", "", "2", "3"}[i] {
				t.Fatalf("page %d has version %q", i, m.Version)
			}
		}
	}
}
