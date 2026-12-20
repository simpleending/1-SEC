package api

import (
	"net/http"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestHandleEnforceRollback_ReceiptSemantics(t *testing.T) {
	record := &core.ResponseRecord{ID: "local", Action: core.ActionBlockIP, Target: "192.0.2.1", Status: core.ActionStatusSuccess}
	for _, tc := range []struct {
		err     error
		code    int
		attempt string
	}{
		{nil, http.StatusAccepted, "returned"},
		{core.ErrRollbackFailed, http.StatusInternalServerError, "failed"},
		{core.ErrRollbackRequested, http.StatusConflict, "in_progress"},
	} {
		r := core.RollbackReceipt{ID: "receipt", RecordID: record.ID, Attempt: tc.attempt, Effect: "unknown"}
		code, body := rollbackResponse(record.ID, record, r, tc.err)
		if code != tc.code || body["rollback"] != "unknown" || body["receipt"] != r || body["action"] != record.Action || body["target"] != record.Target || record.Status != core.ActionStatusSuccess {
			t.Fatalf("unexpected receipt %d %v", code, body)
		}
	}
}
