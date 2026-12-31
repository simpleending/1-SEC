package benignbench

import (
	"slices"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Exercise the real type index and fan-out independently of the per-module
// measurements. One ordinary record for each route goes through all listeners.
// Cross-deliveries are intentional and never enter benchmark denominators.
func TestBenignRegistryFanout(t *testing.T) {
	if len(routes) != 16 {
		t.Fatal("review the built-in route catalog")
	}
	logger := zerolog.Nop()
	reg := core.NewModuleRegistry(logger)
	reporters := make(map[string]core.InputReporter)
	for i := range routes {
		m, _, stop := localModule(t, i)
		t.Cleanup(stop)
		if err := reg.Register(m); err != nil {
			t.Fatal(err)
		}
		reporters[m.Name()] = m.(core.InputReporter)
	}
	type counts struct{ handled, samples, reported uint64 }
	for i, r := range routes {
		e := fixture(r, i, false, time.Now().UTC())
		before := make(map[string]counts)
		for n, rep := range reporters {
			q := rep.InputSummary()
			before[n] = counts{reg.Activity(n).Handled, q.Samples, q.Reported}
		}
		reg.RouteEvent(e, logger)
		for _, m := range reg.All() {
			n := m.Name()
			b := before[n]
			a := reg.Activity(n)
			eligible := len(m.EventTypes()) == 0 || slices.Contains(m.EventTypes(), r.kind)
			want := b.handled
			if eligible {
				want++
			}
			if a.Failed != 0 || a.InFlight != 0 || a.Handled != want {
				t.Errorf("%s -> %s want %d calls, got %+v", r.kind, n, want, a)
			}
			if n == r.module {
				q := reporters[n].InputSummary()
				if !eligible || q.Samples != b.samples+1 || q.Reported != b.reported+1 {
					t.Errorf("%s -> %s missing primary receipt", r.kind, n)
				}
			}
		}
	}
	metrics := reg.GetMetrics()
	if len(metrics["module_errors"].(map[string]int64)) != 0 || metrics["routing_skipped"].(int64) != 0 || metrics["events_routed"].(int64) != int64(len(routes)) {
		t.Fatal(metrics)
	}
}
