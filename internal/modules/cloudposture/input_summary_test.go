package cloudposture

import (
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceScans(t *testing.T) {
	now := time.Now().UTC()
	e := core.NewSecurityEvent("reports", "config_scan", core.SeverityInfo, "review")
	e.Details = map[string]any{"provider": "example", "region": "west", "scope_id": "demo", "scan_complete": true, "observed_at": now.Format(time.RFC3339), "resource_count": 0, "high_count": 0, "critical_count": 0}
	if scanEvidence(e, now) != core.InputUnavailable {
		t.Fatal("empty inventory")
	}
	e.Details["resource_count"] = float64(4)
	if scanEvidence(e, now) != core.InputReported || scanEvidence(e, now.Add(48*time.Hour)) != core.InputStale {
		t.Fatal("age not evaluated")
	}
	e.Details["high_count"] = 1.2
	if scanEvidence(e, now) != core.InputInconsistent {
		t.Fatal("fractional observation")
	}
	delete(e.Details, "high_count")
	if scanEvidence(e, now) != core.InputMissing {
		t.Fatal("absent count")
	}
}
