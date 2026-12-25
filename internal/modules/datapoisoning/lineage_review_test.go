package datapoisoning

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (f *lineageFixture) junk(n int) {
	f.t.Helper()
	for i := range n {
		if err := os.WriteFile(filepath.Join(f.dir, fmt.Sprintf("junk-%05d.json", i)), nil, 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
}

func TestJunkFilesDoNotStopLineage(t *testing.T) {
	f := newLineageFixture(t)
	one := f.publish("v1.json", f.key, manifest(1, "", "one"))
	f.junk(1100)
	g, cp := f.start(nil)
	if n := strings.Count(cp.lineageKinds(), "unverifiable"); n == 0 || n > maxLineageRejects+1 {
		t.Fatalf("%d alerts for junk", n)
	}
	f.publish("v2.json", f.key, manifest(2, one, "two"))
	if err := g.lineage.Load().update(); err != nil {
		t.Fatal(err)
	}
	f.send(g, "reviews", contentHash("two"))
	if s := g.LineageStats(); s.Verified != 1 || s.Mismatch != 0 || s.LastError != "" || s.CheckedAt.IsZero() {
		t.Fatalf("%+v", s)
	}
}

func TestFailedLineageCheckIsVisible(t *testing.T) {
	f := newLineageFixture(t)
	f.publish("v1.json", f.key, manifest(1, "", "one"))
	g, cp := f.start(nil)
	moved := f.dir + "-gone"
	if err := os.Rename(f.dir, moved); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := g.lineage.Load().update(); err == nil {
			t.Fatal("no error")
		}
	}
	f.send(g, "reviews", contentHash("two"))
	if s := g.LineageStats(); s.LastError == "" || s.Mismatch != 0 || s.Unverifiable != 1 {
		t.Fatalf("%+v", s)
	}
	if got := cp.lineageKinds(); got != "check_failed,unverifiable" {
		t.Fatal(got)
	}
	if err := os.Rename(moved, f.dir); err != nil {
		t.Fatal(err)
	}
	if err := g.lineage.Load().update(); err != nil || g.LineageStats().LastError != "" {
		t.Fatalf("%v %+v", err, g.LineageStats())
	}
}

func TestLineageStartsWithoutItsFolder(t *testing.T) {
	f := newLineageFixture(t)
	if err := os.Remove(f.dir); err != nil {
		t.Fatal(err)
	}
	g, cp := f.start(nil)
	f.send(g, "reviews", contentHash("one"))
	if s := g.LineageStats(); !s.Enabled || s.LastError == "" || s.Unverifiable != 1 || !strings.Contains(cp.lineageKinds(), "check_failed") {
		t.Fatalf("%+v %s", s, cp.lineageKinds())
	}
}

func TestOldVersionsCanBeRemoved(t *testing.T) {
	f := newLineageFixture(t)
	one := f.publish("v1.json", f.key, manifest(1, "", "one"))
	two := f.publish("v2.json", f.key, manifest(2, one, "two"))
	three := f.publish("v3.json", f.key, manifest(3, two, "three"))
	g, cp := f.start(nil)
	_ = os.Remove(filepath.Join(f.dir, "v1.json"))
	f.publish("v4.json", f.key, manifest(4, three, "four"))
	if err := g.lineage.Load().update(); err != nil {
		t.Fatal(err)
	}
	f.send(g, "reviews", contentHash("four"))
	if got := cp.lineageKinds(); got != "" || g.LineageStats().Verified != 1 {
		t.Fatalf("%s %+v", got, g.LineageStats())
	}
	// A gap after the accepted version is still a broken history.
	_ = os.Remove(filepath.Join(f.dir, "v3.json"))
	if err := g.lineage.Load().update(); err != nil || cp.lineageKinds() != "broken" {
		t.Fatalf("%v %s", err, cp.lineageKinds())
	}
}

func TestEventsDoNotWaitForASlowFolder(t *testing.T) {
	f := newLineageFixture(t)
	f.publish("v1.json", f.key, manifest(1, "", "one"))
	g, _ := f.start(nil)
	l := g.lineage.Load()
	l.refreshing.Lock() // a check that hangs on a network folder
	defer l.refreshing.Unlock()
	l.mu.Lock()
	l.nextRefresh = time.Time{}
	l.mu.Unlock()
	started := time.Now()
	for range 5 {
		f.send(g, "reviews", contentHash("other"))
	}
	if took := time.Since(started); took > 3*lineageEventWait {
		t.Fatalf("events waited %s", took)
	}
}
