package main

import (
	"encoding/json"
	"strconv"
	"testing"
)

func TestDashboardEvidence(t *testing.T) {
	b, r, top, _ := dashboardTraffic([]byte(`{"bus":{"events_published":9007199254740993,"events_failed":null},"routing":{"events_routed":7,"routing_skipped":1,"events_by_type":{"z":1,"b":1,"a":1,"d":1,"e":1,"c":2}}}`))
	if b != "events:9007199254740993  alerts:unknown  failed:unknown" || r != "submitted:7  skipped:1  dropped:unknown" || top != "c:2  a:1  b:1  d:1  e:1" {
		t.Fatal(b, r, top)
	}
	var ar dashboardArchive
	if err := json.Unmarshal([]byte(`{"enabled":true,"bytes_written":2048,"files_rotated":0,"events_archived":3,"write_failures":1}`), &ar); err != nil {
		t.Fatal(err)
	}
	a, w := ar.summary()
	if a != "events:3  alerts:unknown  responses:unknown" || w != "2.0 KiB logical  sampled out:unknown  rotations:0  write failures:1" {
		t.Fatal(a, w)
	}
	if _, _, x, _ := dashboardTraffic(nil); x != "" {
		t.Fatal(x)
	}
}

func BenchmarkTopEventCounts(b *testing.B) {
	counts := map[string]int64{}
	for i := 0; i < 1024; i++ {
		counts["event-"+strconv.Itoa(i)] = int64(1 + i%23)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if topEventCounts(counts) == "" {
			b.Fatal("empty")
		}
	}
}
