package core

import (
	"errors"
	"testing"

	"github.com/rs/zerolog"
)

func TestRollbackReceiptBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, attempt, effect string
		fail, confirm         bool
	}{{"command only", "returned", "unknown", false, false},
		{"independent receipt", "returned", "verified", false, true},
		{"failure", "failed", "unknown", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			original := &ResponseRecord{ID: "fixture", Action: ActionBlockIP, Target: "192.0.2.1", Status: ActionStatusSuccess}
			re := &ResponseEngine{logger: zerolog.Nop(), records: []*ResponseRecord{original}}
			calls := 0
			apply := func(r ResponseRecord) error {
				calls++
				if snapshot := re.FindRecord(r.ID); snapshot.Rollback == nil || snapshot.Rollback.Attempt != "in_progress" {
					t.Fatal("missing pending snapshot")
				}
				if _, err := re.rollbackRecord(r.ID, false, nil, nil); err != ErrRollbackRequested {
					t.Fatal("concurrent request not rejected")
				}
				if tc.fail {
					return errors.New("fixture detail never returned")
				}
				return nil
			}
			receipt, err := re.rollbackRecord("fixture", true, apply, func(r ResponseRecord) bool {
				if tc.fail {
					t.Fatal("readback after failure")
				}
				return tc.confirm && r.ID == "fixture"
			})
			if (tc.fail && err != ErrRollbackFailed) || (!tc.fail && err != nil) || receipt.Attempt != tc.attempt || receipt.Effect != tc.effect || receipt.Finished == nil || receipt.ID == "" {
				t.Fatalf("unexpected outcome %v %v", receipt, err)
			}
			got := re.GetRecords(1, "")[0]
			if got.Status != ActionStatusSuccess || got.Rollback.ID != receipt.ID || original.Rollback != nil {
				t.Fatal("lost original or final snapshot")
			}
			if same, err := re.rollbackRecord("fixture", false, apply, nil); err != ErrRollbackRequested || same.ID != receipt.ID || calls != 1 {
				t.Fatal("duplicate attempt")
			}
		})
	}
}

func TestRemoteRollbackRemainsIPOnly(t *testing.T) {
	re := &ResponseEngine{records: []*ResponseRecord{{ID: "x", Action: ActionDisableUser, Status: ActionStatusSuccess}}}
	if _, err := re.rollbackRecord("x", true, nil, nil); err != ErrRollbackUnsupported {
		t.Fatal(err)
	}
}
