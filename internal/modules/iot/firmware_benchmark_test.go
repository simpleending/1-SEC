package iot

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// BenchmarkFirmwareInventoryReceipt measures the whole in-memory handler.
// Only the optional fields vary. All four reports describe the same devices.
func BenchmarkFirmwareInventoryReceipt(b *testing.B) {
	for _, fixture := range []struct {
		name           string
		digest, labels bool
	}{
		{"Basic", false, false}, {"Digest", true, false},
		{"Labels", false, true}, {"Complete", true, true},
	} {
		b.Run(fixture.name, func(b *testing.B) {
			s := &Shield{fwIntegrity: NewFirmwareIntegrityDB()}
			now := time.Now().UTC()
			events := make([]*core.SecurityEvent, 1024)
			for i := range events {
				d := map[string]any{
					"device_id":     fmt.Sprintf("team-%06d", i%32),
					"vendor":        "Example Instruments",
					"model":         fmt.Sprintf("meter-%d", (i%32)%6),
					"release_train": "stable", "firmware_version": "3.4.2",
					"observed_at": now.Add(-time.Minute).Format(time.RFC3339),
					"tenant_id":   "example-lab",
				}
				if fixture.digest {
					d["firmware_hash"] = strings.Repeat("a", 64)
					d["expected_hash"] = d["firmware_hash"]
				}
				if fixture.labels {
					d["action"] = "status_note"
					d["command"] = "annual review"
					d["operation"] = "quarterly summary"
					d["command_line"] = "available"
				}
				events[i] = &core.SecurityEvent{
					Type: "firmware_check", ObservationOnly: true, Details: d, Timestamp: now,
					SourceIP: fmt.Sprintf("2001:db8:1::%x", i%32+1), DestIP: "2001:db8:2::1",
				}
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if err := s.HandleEvent(events[i%len(events)]); err != nil {
					b.Fatal(err)
				}
				i++
			}
			if got := s.InputSummary(); got.Samples != uint64(b.N) || got.Reported != got.Samples {
				b.Fatalf("missing receipts %+v", got)
			}
		})
	}
}
