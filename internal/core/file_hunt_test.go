package core

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestActivityRequestScope(t *testing.T) {
	for _, mode := range []string{"top", "fallback", "agree", "conflicting", "invalid"} {
		c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
		a, b := activityFixture("api_request"), activityFixture("agent_action")
		a.RequestID = "sample"
		b.RequestID = a.RequestID
		switch mode {
		case "fallback":
			b.RequestID = ""
			b.Details["request_id"] = "sample"
		case "agree":
			b.Details["request_id"] = "sample"
		case "conflicting":
			b.Details["request_id"] = "different"
		case "invalid":
			b.Details["request_id"] = false
		}
		c.Observe(a)
		c.Observe(b)
		matched := false
		for _, g := range c.Status().Activity.Groups {
			matched = matched || g.Relationship == "request"
		}
		if matched != (mode != "conflicting" && mode != "invalid") {
			t.Fatal(mode)
		}
	}
}

func TestHuntOnlyNumericScopeAndDeltas(t *testing.T) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	now := time.Now()
	c.activity.now = func() time.Time { return now }
	observe := func(n int, tenant string) {
		e := activityFixture("file_created")
		e.Details["tenant_id"] = tenant
		e.Details["path"] = fmt.Sprintf("private%d", n)
		e.Details["new_hash"] = strings.Repeat("c", 64)
		c.Observe(e)
	}
	observe(1, "office")
	observe(2, "office")
	observe(1, "other")
	var cur huntCursor
	f := cur.frame(c.activity)
	if len(f.Rows) != 3 || f.Rows[0] != [4]uint64{1, 1, 1, 1} || f.Rows[1] != [4]uint64{2, 2, 1, 1} || f.Rows[2] != [4]uint64{3, 3, 3, 3} {
		t.Fatal(f.Rows)
	}
	b, _ := json.Marshal(f.huntFrame)
	if strings.Contains(string(b), "private") || strings.Contains(string(b), "office") || strings.Contains(string(b), "cc") {
		t.Fatal(string(b))
	}
	good := `{"v":1,"through":3,"indexed":3,"total":1,"matches":[{"relation":"same_content","samples":[2,1],"paths":2}]}`
	s, err := f.verify([]byte(good))
	if err != nil || s.State != "observed" || len(s.Matches) != 1 {
		t.Fatal(s, err)
	}
	for _, bad := range []string{good + "{}", strings.Replace(good, "[2,1]", "[3,1]", 1), strings.Replace(good, "[2,1]", "[2,2]", 1), strings.Replace(good, "same_content", "same_writer", 1), strings.Replace(good, "through\":3", "through\":2", 1), "{}"} {
		if _, err = f.verify([]byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	if len(cur.frame(c.activity).Rows) != 0 {
		t.Fatal("sent old observations twice")
	}
	now = now.Add(time.Minute)
	observe(4, "office")
	if f = cur.frame(c.activity); len(f.Rows) != 1 || f.Rows[0] != [4]uint64{4, 4, 1, 1} {
		t.Fatal(f.Rows)
	}
	now = now.Add(14 * time.Minute)
	if f = cur.frame(c.activity); f.Floor != 4 || len(f.samples) != 1 || len(f.Rows) != 0 {
		t.Fatal(f.Floor)
	}
	observe(5, "office")
	if cur.frame(c.activity).Rows[0][2] != 1 {
		t.Fatal("key expired early")
	}
	now = now.Add(activityWindow)
	if f = cur.frame(c.activity); len(f.samples) != 0 || len(cur.refs) != 0 || f.Floor != 6 {
		t.Fatal(f.Floor)
	}
}

func TestHuntMissingWorkerAndStaleStatus(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RustEngine.FileHunt = true
	cfg.RustEngine.Binary = "1sec-engine"
	if _, err := NewEngine(cfg); err == nil {
		t.Fatal("accepted implicit executable")
	}
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	if c.Status().Hunter.State != "disabled" {
		t.Fatal("default changed")
	}
	earlier := time.Now().Add(-time.Minute)
	c.hunt.set(FileHuntStatus{State: "observed", AsOf: &earlier, Indexed: 3})
	if s := c.Status().Hunter; s.State != "stale" || s.Indexed != 0 {
		t.Fatal(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.hunt.start(ctx, filepath.Join(t.TempDir(), "missing"), c.activity)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline) && c.Status().Hunter.State == "starting"; {
		time.Sleep(time.Millisecond)
	}
	c.Observe(activityFixture("file_created"))
	if s := c.Status(); s.Hunter.State != "unavailable" || s.Activity.Retained != 1 {
		t.Fatal(s)
	}
	cancel()
	c.hunt.wait()
	if c.hunt.status().State != "stopped" {
		t.Fatal("still running")
	}
}

func BenchmarkHuntDelta(b *testing.B) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	for n := 0; n < activityLimit; n++ {
		e := activityFixture("file_created")
		e.Details["path"] = fmt.Sprintf("office/%d", n)
		e.Details["new_hash"] = fmt.Sprintf("%064x", n/2)
		c.Observe(e)
	}
	var cur huntCursor
	cur.frame(c.activity)
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		cur.frame(c.activity)
	}
}

func TestHuntSnapshotsAreIndependent(t *testing.T) {
	now := time.Now()
	var h fileHunter
	h.set(FileHuntStatus{State: "observed", AsOf: &now, Matches: []FileHuntMatch{{Relation: "same_content", Paths: 2, Samples: []uint64{2, 1}, Alerts: []string{"sample"}}}})
	a := h.status()
	*a.AsOf = time.Time{}
	a.Matches[0].Samples[0] = 99
	a.Matches[0].Alerts[0] = "changed"
	a.Matches[0].Paths = 33
	b := h.status()
	if b.State != "observed" || b.Matches[0].Samples[0] != 2 || b.Matches[0].Alerts[0] != "sample" || b.Matches[0].Paths != 2 {
		t.Fatal(b)
	}
}

func TestHuntLinksArrivingAfterIndexReply(t *testing.T) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	now := time.Now()
	c.activity.now = func() time.Time { return now }
	a, b := activityFixture("file_created"), activityFixture("file_created")
	a.Details["path"] = "calendar"
	b.Details["path"] = "archive"
	for _, e := range []*SecurityEvent{a, b} {
		e.Details["new_hash"] = strings.Repeat("b", 64)
		c.Observe(e)
	}
	c.Ingest(NewAlert(a, "calendar", ""))
	var cur huntCursor
	f := cur.frame(c.activity)
	s, err := f.verify([]byte(`{"v":1,"through":2,"indexed":2,"total":1,"matches":[{"relation":"same_content","samples":[2,1],"paths":2}]}`))
	if err != nil || len(s.Matches[0].Alerts) != 1 {
		t.Fatal(s, err)
	}
	c.hunt.set(s)
	late := NewAlert(b, "archive", "")
	c.Ingest(late)
	h := c.Status().Hunter
	if h.State != "observed" || len(h.Matches) != 1 || len(h.Matches[0].Alerts) != 2 || h.Matches[0].Alerts[0] != late.ID {
		t.Fatal(h)
	}
	if len(c.hunt.status().Matches[0].Alerts) != 1 {
		t.Fatal("changed the original receipt")
	}
	now = now.Add(activityWindow)
	if h = c.Status().Hunter; h.State != "stale" || len(h.Matches) != 0 {
		t.Fatal("expired sample shown", h)
	}
}
