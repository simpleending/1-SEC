package ransomware

import (
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestInputEvidenceRecovery(t *testing.T) {
	now := time.Now().UTC()
	e := core.NewSecurityEvent("reports", "backup_status", core.SeverityInfo, "review")
	e.Details = map[string]any{"asset_id": "reports", "backup_id": "sample", "restore_test_backup_id": "sample", "restore_test_result": "passed", "backup_at": now.Add(-time.Hour).Format(time.RFC3339)}
	if recoveryEvidence(e, now) != core.InputMissing {
		t.Fatal("missing test time")
	}
	e.Details["restore_test_at"] = now.Add(-2 * time.Hour).Format(time.RFC3339)
	if recoveryEvidence(e, now) != core.InputInconsistent {
		t.Fatal("test predates copy")
	}
	e.Details["restore_test_at"] = now.Format(time.RFC3339)
	if recoveryEvidence(e, now.Add(time.Hour*25)) != core.InputStale {
		t.Fatal("stale backup")
	}
	e.Details["restore_test_result"] = "pending"
	if recoveryEvidence(e, now) != core.InputUnavailable {
		t.Fatal("incomplete test")
	}
}
