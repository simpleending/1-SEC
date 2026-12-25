package datapoisoning

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestNewVersionIsNotAMismatchWhileTheFolderIsRead(t *testing.T) {
	f := newLineageFixture(t)
	one := f.publish("v1.json", f.key, manifest(1, "", "one"))
	g, cp := f.start(nil)
	l := g.lineage.Load()
	f.publish("v2.json", f.key, manifest(2, one, "two"))
	l.refreshing.Lock() // a slow network folder
	l.mu.Lock()
	l.nextRefresh = time.Time{}
	l.mu.Unlock()
	for _, content := range []string{"two", "two", "poisoned"} {
		f.send(g, "reviews", contentHash(content))
	}
	if got := cp.lineageKinds(); got != "" {
		t.Fatalf("reported %s before the folder was read", got)
	}
	l.refreshing.Unlock()
	for deadline := time.Now().Add(20 * time.Second); cp.lineageKinds() == ""; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the waiting events were never judged")
		}
	}
	if s := g.LineageStats(); cp.lineageKinds() != "mismatch" || s.Verified != 2 || s.Mismatch != 1 {
		t.Fatalf("%s %+v", cp.lineageKinds(), s)
	}
}

func TestWaitingDatasetEventsAreBounded(t *testing.T) {
	f := newLineageFixture(t)
	f.publish("v1.json", f.key, manifest(1, "", "one"))
	g, cp := f.start(nil)
	l := g.lineage.Load()
	l.waitMu.Lock()
	l.checking, l.waiting = true, append(l.waiting, make([]*core.SecurityEvent, maxLineageWaiting)...)
	l.waitMu.Unlock()
	f.send(g, "reviews", contentHash("other"))
	if got := cp.lineageKinds(); got != "unverifiable" || g.LineageStats().Unverifiable != 1 {
		t.Fatalf("%q %+v", got, g.LineageStats())
	}
}

func TestSecondRootIsAForkAfterTheFirstIsRemoved(t *testing.T) {
	f := newLineageFixture(t)
	one := f.publish("v1.json", f.key, manifest(1, "", "one"))
	f.publish("v2.json", f.key, manifest(2, one, "two"))
	g, cp := f.start(nil)
	if err := os.Remove(filepath.Join(f.dir, "v1.json")); err != nil {
		t.Fatal(err)
	}
	f.publish("v3.json", f.key, manifest(3, "", "unrelated"))
	if err := g.lineage.Load().update(); err != nil {
		t.Fatal(err)
	}
	if got := cp.lineageKinds(); got != "fork" {
		t.Fatalf("got %q", got)
	}
	f.send(g, "reviews", contentHash("unrelated"))
	if g.LineageStats().Verified != 0 {
		t.Fatal("a second history was trusted")
	}
}
