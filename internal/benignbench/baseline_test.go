package benignbench

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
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
	Module, Event, Label, Scope, Profile, RecordStates string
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
		"runtime_watcher": {Enabled: true, Settings: map[string]any{"watch_paths": []string{}, "realtime_enabled": false, "realtime_watch_paths": []string{}, "process_monitor": false, "autostart_watch": false}},
		"ransomware":      {Enabled: true, Settings: map[string]any{"canary_state_file": os.DevNull}},
	}}
	pipe := core.NewAlertPipeline(zerolog.Nop(), 64)
	ctx, cancel := context.WithCancel(t.Context())
	if err := m.Start(ctx, nil, pipe, cfg); err != nil {
		cancel()
		t.Fatal(err)
	}
	return m, pipe, sync.OnceFunc(func() {
		cancel()
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
	})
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
	ledger, err := newCaseLedger(r.module, events)
	if err != nil {
		t.Fatal(err)
	}
	pipe.AddHandler(ledger.receive)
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
		t0 := clock()
		err := m.HandleEvent(e)
		times[k] = clock() - t0
		if err != nil {
			t.Fatalf("%s record %d: %v", r.module, k, err)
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
	stop()
	if err := ledger.finishWithPlan(&o, expectations(r, n, repeat)); err != nil {
		t.Fatal(err)
	}
	return o
}

func sameResults(a, b outcome) bool {
	return a.RecordStates == b.RecordStates && a.Notices == b.Notices && a.Flagged == b.Flagged && a.Alerts == b.Alerts && maps.Equal(a.Types, b.Types)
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
	first := map[[2]string]outcome{}
	for round := range rounds {
		for offset := range routes {
			i := (offset + round*7) % len(routes)
			t.Run(fmt.Sprintf("%s-%d", routes[i].module, round), func(t *testing.T) {
				var profiles [2]string
				for j := range 2 {
					size := n
					if routes[i].scope == "non-speech" {
						size = min(n, 256)
					}
					repeat := (round+j)%2 == 1
					result := collect(t, i, size, round, repeat)
					key := [2]string{result.Module, result.Profile}
					if round == 0 {
						first[key] = result
					} else if initial, ok := first[key]; ok && !sameResults(initial, result) {
						t.Fatal("per-record results changed across timing rounds")
					}
					data, err := json.Marshal(result)
					if err != nil {
						t.Fatal(err)
					}
					fmt.Println("MEASURE", string(data))
					if round == rounds-1 {
						verifyCases(t, i, size, repeat, result)
						profiles[(round+j)%2] = result.RecordStates
					}
				}
				if round == rounds-1 && !t.Failed() {
					distinct, err := distinctCases(routes[i], profiles[0], profiles[1])
					if err != nil {
						t.Fatal(err)
					}
					data, err := json.Marshal(distinct)
					if err != nil {
						t.Fatal(err)
					}
					fmt.Println("DISTINCT", string(data))
				}
			})
		}
	}
}
