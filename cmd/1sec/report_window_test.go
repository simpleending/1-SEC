package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestObserverDashboardWindow(t *testing.T) {
	var p reportWindow
	data := func(epoch, n, reject, retry int) []byte {
		return []byte(fmt.Sprintf(`{"bus":{"observer_reports_epoch_ms":%d,"observer_reports_available":1,"observer_reports_pending":%d,"observer_reports_capacity":1024,"observer_reports_capacity_bytes":16777216,"observer_reports_pending_bytes":80,"observer_reports_oldest_seconds":2,"observer_reports_rejected":%d,"observer_reports_retry_errors":%d,"observer_reports_blocked":0,"observer_reports_confirmed":5}}`, epoch, n, reject, retry))
	}
	for _, tc := range []struct {
		raw  []byte
		want string
	}{
		{data(1, 3, 0, 0), "3/1024 queued, 80 B/16.0 MiB • oldest 2s • blocked false • broker confirmed 5"},
		{data(1, 0, 1, 2), "change +1/+2"},
		{data(2, 0, 3, 2), "counters reset"},
		{data(2, 0, 1, 0), "counters reset"},
		{nil, "unknown"},
		{[]byte(`{"bus":{"observer_reports_available":null}}`), "unknown"},
		{data(2, 1, 1, 1), "process totals"},
		{[]byte(`{"bus":{"observer_reports_available":0,"observer_reports_rejected":2}}`), "unavailable • rejected 2"},
		{[]byte(`{"bus":{"observer_reports_available":1}}`), "unknown"},
	} {
		if got := p.summary(tc.raw); !strings.Contains(got, tc.want) {
			t.Fatalf("got %s want %s", got, tc.want)
		}
	}
}
