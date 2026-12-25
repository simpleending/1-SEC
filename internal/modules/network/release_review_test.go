package network

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func connection(details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("test", "network_connection", core.SeverityInfo, "")
	e.Details = details
	return e
}

func TestUnansweredNeedsAFinishedConnection(t *testing.T) {
	for _, c := range []struct {
		details map[string]any
		want    bool
	}{
		{map[string]any{"bytes_in": 0, "bytes_out": 66}, true},
		{map[string]any{"bytes_in": 0, "state": "SYN_SENT"}, true},
		{map[string]any{"bytes_in": 0, "status": "timed out"}, true},
		{map[string]any{"bytes_in": 0, "bytes_out": 0}, false},
		{map[string]any{"bytes_in": 40, "bytes_out": 66}, false},
		{map[string]any{"bytes_out": 66}, false},
	} {
		if got := unanswered(connection(c.details)); got != c.want {
			t.Errorf("%v: %v", c.details, got)
		}
	}
}

func TestSharedAddressRange(t *testing.T) {
	for ip, want := range map[string]bool{"100.64.0.1": true, "100.127.9.9": true, "100.128.0.1": false, "100.63.0.1": false, "203.0.113.9": true, "240.0.0.1": false, "0.0.0.0": false, "192.0.0.8": true} {
		if privateUse.MatchString(ip) != want {
			t.Error(ip)
		}
	}
}

func TestUploadIsComparedWithTheUsualAmount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newUploadWatch()
		const gb = 1 << 30
		for day := range 10 {
			if got := w.record("10.0.0.5", "backup.example", 4.5*gb+float64(day)); got != 0 {
				t.Fatalf("day %d: an ordinary backup was reported", day)
			}
			time.Sleep(25 * time.Hour)
		}
		if w.record("10.0.0.5", "backup.example", 900*gb) == 0 {
			t.Fatal("200 times the usual amount was not reported")
		}
		if w.record("10.0.0.6", "new.example", 6*gb) == 0 {
			t.Fatal("a large upload to a new place was not reported")
		}
	})
}

// One computer that contacts everyone must not hide another one's beacon.
func TestBeaconSurvivesAFloodFromAnotherSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewC2Detector()
		found := false
		for i := range 14 {
			found = c.Analyze("10.0.0.5", "45.9.148.3", 443, "tcp", 310, 220, 0).Beaconing || found
			for j := range 12000 {
				c.Analyze("10.0.0.66", fmt.Sprintf("45.%d.%d.%d", i, j/250, j%250), 443, "tcp", 1, 1, 0)
				c.Analyze(fmt.Sprintf("91.%d.%d.%d", i, j/250, j%250), "10.0.0.9", 443, "tcp", 1, 1, 0)
			}
			time.Sleep(time.Minute)
		}
		if !found {
			t.Fatal("the beacon was forgotten")
		}
		total := 0
		for _, n := range c.perSource {
			total += n
		}
		if total != c.connections.Len() || c.perSource["10.0.0.66"] > connectionsPerSource || len(c.perSource) != 2 {
			t.Fatalf("counted %d of %d connections, sources %v", total, c.connections.Len(), c.perSource)
		}
	})
}
