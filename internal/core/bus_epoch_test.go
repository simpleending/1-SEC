package core

import "testing"

func TestBusMetricEpochWithoutObserver(t *testing.T) {
	bus := &EventBus{reportingEpochMS: 123456, metrics: &BusMetrics{}}
	for range 2 {
		got := bus.GetMetrics()
		if got["bus_epoch_ms"] != 123456 || got["observer_reports_available"] != 0 {
			t.Fatal("lifetime must be independent of delivery support")
		}
	}
}
