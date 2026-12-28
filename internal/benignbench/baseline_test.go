package benignbench

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/builtin"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/rs/zerolog"
)

// The timed section excludes construction, source collection, transport,
// initialization and receipt validation. All modules see independent data.
type outcome struct {
	Module, Event, Label, Scope, Profile               string
	Round, Samples, Reported, Flagged, Notices, Alerts int
	Types                                              map[string]int
	ClockNS, WallNS, MedianNS, P95NS, P99NS            int64
	Bytes, Allocs                                      uint64
}

func localModule(t *testing.T, i int) (core.Module, *core.AlertPipeline, func()) {
	t.Helper()
	all := builtin.New()
	if len(all) != len(routes) || all[i].Name() != routes[i].module {
		t.Fatal("module catalog changed")
	}
	m := all[i]
	if m.Name() == aiengine.ModuleName {
		m = aiengine.NewCorrelationOnly()
	}
	if kinds := m.EventTypes(); len(kinds) > 0 && !slices.Contains(kinds, routes[i].kind) {
		t.Fatalf("unroutable %s", routes[i].kind)
	}
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{
		"runtime_watcher": {Enabled: true, Settings: map[string]any{"watch_paths": []string{}, "realtime_enabled": false, "realtime_watch_paths": []string{}, "process_monitor": false}},
		"ransomware":      {Enabled: true, Settings: map[string]any{"canary_state_file": os.DevNull}},
	}}
	pipe := core.NewAlertPipeline(zerolog.Nop(), 64)
	ctx, cancel := context.WithCancel(t.Context())
	if err := m.Start(ctx, nil, pipe, cfg); err != nil {
		cancel()
		t.Fatal(err)
	}
	return m, pipe, func() {
		cancel()
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

func collect(t *testing.T, i, n, round int, repeat bool) outcome {
	t.Helper()
	r := routes[i]
	o := outcome{Module: r.module, Event: r.kind, Label: r.label, Scope: r.scope, Profile: "spread", Round: round, Types: map[string]int{}}
	if repeat {
		o.Profile = "repeat"
	}
	m, pipe, stop := localModule(t, i)
	defer stop()
	reporter, ok := m.(core.InputReporter)
	if !ok {
		t.Fatal("no receipt counters")
	}
	events := make([]*core.SecurityEvent, n)
	now := time.Now().UTC()
	for k := range events {
		events[k] = fixture(r, k, repeat, now)
	}
	var emitted atomic.Int64
	notices := make([]*core.Alert, 0, 32)
	pipe.AddHandler(func(a *core.Alert) {
		if a.Severity >= core.SeverityLow {
			emitted.Add(1)
		}
		notices = append(notices, a)
	})
	from := reporter.InputSummary()
	times := make([]int64, n)
	clock := newClock()
	empty := make([]int64, 257)
	for k := range empty {
		begin := clock()
		empty[k] = clock() - begin
	}
	slices.Sort(empty)
	o.ClockNS = empty[len(empty)/2]
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	start := clock()
	for k, e := range events {
		previous := emitted.Load()
		t0 := clock()
		err := m.HandleEvent(e)
		times[k] = clock() - t0
		if err != nil {
			t.Fatalf("%s record %d: %v", r.module, k, err)
		}
		if emitted.Load() != previous {
			o.Flagged++
		}
	}
	o.WallNS = clock() - start
	runtime.ReadMemStats(&b)
	to := reporter.InputSummary()
	o.Samples = int(to.Samples - from.Samples)
	o.Reported = int(to.Reported - from.Reported)
	if o.Samples != n || o.Reported != n {
		t.Fatalf("%s wanted %d complete receipts: %+v", r.module, n, to)
	}
	o.Bytes = b.TotalAlloc - a.TotalAlloc
	o.Allocs = b.Mallocs - a.Mallocs
	slices.Sort(times)
	q := func(p float64) int64 { return times[int(math.Ceil(p*float64(n)))-1] }
	o.MedianNS, o.P95NS, o.P99NS = q(.5), q(.95), q(.99)
	if o.P95NS == 0 || o.WallNS <= 0 {
		t.Fatal("insufficient timer resolution")
	}
	for _, alert := range notices {
		if alert.Severity >= core.SeverityLow {
			o.Alerts++
		} else {
			o.Notices++
		}
		o.Types[alert.Severity.String()+"/"+alert.Type]++
	}
	if o.Alerts != int(emitted.Load()) || o.Flagged > o.Alerts {
		t.Fatal("count mismatch")
	}
	return o
}

// Default execution checks all fixtures. The explicit opt-in runs each
// profile five times, rotating module order to reduce fixed-order bias.
func TestBenignBaseline(t *testing.T) {
	n, rounds := 8, 1
	if os.Getenv("ONESEC_BENIGN_BASELINE") == "full" {
		n, rounds = 1024, 5
	}
	seen := map[string]bool{}
	for _, r := range routes {
		if seen[r.module] || strings.TrimSpace(r.label) == "" {
			t.Fatal("duplicate or unlabeled fixture")
		}
		seen[r.module] = true
	}
	for round := range rounds {
		for offset := range routes {
			i := (offset + round*7) % len(routes)
			t.Run(fmt.Sprintf("%s-%d", routes[i].module, round), func(t *testing.T) {
				for j := range 2 {
					size := n
					if routes[i].scope == "non-speech" {
						size = min(n, 256)
					}
					result := collect(t, i, size, round, (round+j)%2 == 1)
					data, err := json.Marshal(result)
					if err != nil {
						t.Fatal(err)
					}
					fmt.Println("MEASURE", string(data))
				}
			})
		}
	}
}
