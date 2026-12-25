package core

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
)

func TestSourceWindowUsesRetainedEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
		c.chains = nil
		report := func(name string, at time.Time) {
			c.Ingest(&Alert{Module: name, Severity: SeverityMedium, Timestamp: at, Metadata: map[string]any{"source_ip": "192.0.2.3"}})
		}
		initial := time.Now()
		report("office", initial)
		report("late", initial.Add(-time.Hour))
		if s := c.Status(); s.ActiveSources != 1 || s.Sources[0].AlertCount != 1 || s.SourceExpired != 1 {
			t.Error("already expired evidence entered the window")
		}
		time.Sleep(5 * time.Minute)
		second := time.Now()
		report("calendar", second)
		time.Sleep(10 * time.Minute)
		if s := c.Status(); s.ActiveSources != 1 || s.Sources[0].AlertCount != 1 || s.Sources[0].Modules["office"] != 0 || !s.Sources[0].FirstSeen.Equal(second) {
			t.Error("report includes expired members")
		}
		time.Sleep(5 * time.Minute)
		if s := c.Status(); s.ActiveSources != 0 || len(s.Sources) != 0 {
			t.Error("stale report between cleanup ticks")
		}
		report("calendar", time.Now().Add(time.Hour))
		time.Sleep(c.windowDuration)
		if c.Status().ActiveSources != 0 {
			t.Error("source clock extended the receipt window")
		}
	})
}
func TestSourceQueueOwnsEvidence(t *testing.T) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	a := testAlertWithIP("calendar", "192.0.2.10", SeverityMedium)
	a.EventIDs = []string{"local"}
	a.Metadata["extra"] = "unrelated"
	c.submit(a)
	a.Module = "changed"
	a.Metadata["source_ip"] = "192.0.2.77"
	a.EventIDs[0] = "changed"
	c.ingestSource(<-c.pending)
	w := c.sourceAlerts["192.0.2.10"]
	if w == nil || w.modules["calendar"] != 1 || w.alerts[0].EventIDs[0] != "local" || w.alerts[0].Metadata["extra"] != nil {
		t.Fatal("source queue retained caller-owned data")
	}
	s := c.Status()
	if len(s.Chains) == 0 || len(s.Chains[0].Modules) == 0 {
		t.Fatal("chains unavailable")
	}
	s.Chains[0].Modules[0] = "changed"
	if c.Status().Chains[0].Modules[0] == "changed" {
		t.Error("mutable chain definition escaped")
	}
}
func TestFileHistoryLateRemovalCannotEstablishReturn(t *testing.T) {
	for _, test := range []struct {
		name    string
		times   []int64
		changes []string
		returns int
	}{
		{"late", []int64{5, 1, 2}, []string{"created", "deleted", "created"}, 0},
		{"equal", []int64{5, 5, 6}, []string{"created", "deleted", "created"}, 0},
		{"before high water", []int64{10, 1, 2, 3}, []string{"created", "modified", "deleted", "created"}, 0},
		{"fresh pair after disorder", []int64{5, 1, 6, 7}, []string{"created", "modified", "deleted", "created"}, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
			for i, sec := range test.times {
				e := activityFixture("file_" + test.changes[i])
				e.Timestamp = time.Unix(sec, 0)
				e.Details["path"] = "calendar"
				c.Observe(e)
			}
			f := c.Status().Activity.Files
			if f.Uncertain != 1 || f.Reappeared != test.returns {
				t.Fatal(f)
			}
		})
	}
}

func TestSourceDrainAccountsForAcceptedAndConcurrentWork(t *testing.T) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	c.chains = nil
	add := func(n int) {
		c.submit(testAlertWithIP("calendar", fmt.Sprintf("192.0.2.%d", n%128+1), SeverityMedium))
	}
	for i := 0; i < 512; i++ {
		add(i)
	}
	c.Start(t.Context())
	c.Start(t.Context())
	var wg sync.WaitGroup
	for k := 0; k < 4; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 128; i++ {
				add(i)
			}
		}()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.drain(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	add(0)
	if err := c.drain(ctx); err != nil {
		t.Fatal(err)
	}
	s := c.Status()
	count := 0
	for _, src := range s.Sources {
		count += src.AlertCount
	}
	if count < 512 || count+int(s.SourceQueueDrops) != 1025 || s.SourceQueueDepth != 0 || s.SourceQueueDrops == 0 {
		t.Fatal(count, s.SourceQueueDrops, s.SourceQueueDepth)
	}
}
func TestSourceDrainHasDeadline(t *testing.T) {
	c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
	c.chains = nil
	c.mu.Lock()
	c.submit(testAlertWithIP("calendar", "192.0.2.3", SeverityMedium))
	c.Start(t.Context())
	short, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	err := c.drain(short)
	c.mu.Unlock()
	cancel()
	if err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	if err = c.drain(ctx); err != nil || c.Status().ActiveSources != 1 {
		t.Fatal("worker did not finish", err)
	}
}
