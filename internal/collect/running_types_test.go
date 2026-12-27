package collect

import (
	"slices"
	"testing"
)

type labelCollector struct {
	Collector
	label string
}

func (c labelCollector) Name() string { return c.label }
func TestRunningTypesPrivateAndStartedOnly(t *testing.T) {
	w := &waitingCollector{Collector: labelCollector{label: "jsonlog:private"}, done: make(chan struct{})}
	mgr := &Manager{collectors: []Collector{labelCollector{label: "nginx:private"}, labelCollector{label: "nginx:two"}, labelCollector{label: "unknown"}, w}}
	if got := mgr.RunningTypes(); !slices.Equal(got, []string{"nginx"}) {
		t.Fatal(got)
	}
	w.started = true
	close(w.done)
	if got := mgr.RunningTypes(); !slices.Equal(got, []string{"jsonlog", "nginx"}) {
		t.Fatal(got)
	}
	mgr.collectors = nil
	if got := mgr.RunningTypes(); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
}
