package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

type sampleRollback struct {
	record    core.ResponseRecord
	receipt   core.RollbackReceipt
	firstErr  error
	attempted bool
}

func (s *sampleRollback) FindRecord(id string) *core.ResponseRecord {
	if id != s.record.ID {
		return nil
	}
	return &s.record
}
func (s *sampleRollback) RollbackRecord(id string, remoteOnly bool) (core.RollbackReceipt, error) {
	if remoteOnly || id != s.record.ID {
		return core.RollbackReceipt{}, core.ErrRollbackMissing
	}
	if s.attempted {
		return s.receipt, core.ErrRollbackRequested
	}
	s.attempted = true
	return s.receipt, s.firstErr
}

func TestOfflineEvidenceRollbackHTTP(t *testing.T) {
	for _, tc := range []struct {
		attempt string
		status  int
		err     error
	}{
		{"returned", http.StatusAccepted, nil},
		{"failed", http.StatusInternalServerError, core.ErrRollbackFailed},
		{"in_progress", http.StatusConflict, core.ErrRollbackRequested},
	} {
		t.Run(tc.attempt, func(t *testing.T) {
			s := &Server{engine: &core.Engine{Config: &core.Config{}}}
			sample := &sampleRollback{
				record:   core.ResponseRecord{ID: "sample", Action: core.ActionBlockIP, Target: "192.0.2.1", Status: core.ActionStatusSuccess},
				receipt:  core.RollbackReceipt{ID: "receipt", RecordID: "sample", Attempt: tc.attempt, Effect: "unknown"},
				firstErr: tc.err,
			}
			for _, status := range []int{tc.status, http.StatusConflict} {
				w := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/api/v1/enforce/rollback/sample", nil)
				s.serveRollback(w, req, sample)
				var out struct {
					ID, Rollback string
					Receipt      core.RollbackReceipt
				}
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != status || out.ID != "sample" || out.Rollback != "unknown" || out.Receipt.ID != "receipt" || out.Receipt.RecordID != "sample" || out.Receipt.Attempt != tc.attempt || out.Receipt.Effect != "unknown" {
					t.Fatalf("status %d response %s", w.Code, w.Body.String())
				}
				if sample.record.Rollback != nil || sample.record.Status != core.ActionStatusSuccess {
					t.Fatal("original changed")
				}
			}
		})
	}
}
