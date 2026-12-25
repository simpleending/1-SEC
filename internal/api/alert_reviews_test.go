package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

func patchAlert(s *Server, id, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.handleAlertByID(w, httptest.NewRequest(http.MethodPatch, "/api/v1/alerts/"+id, strings.NewReader(body)))
	return w
}

func TestAlertReviewIsSavedBeforeTheStatusChanges(t *testing.T) {
	s := accessTestServer(t)
	alert := core.NewAlert(core.NewSecurityEvent("auth_fortress", "brute_force", core.SeverityHigh, "x"), "t", "d")
	s.engine.Pipeline.Process(alert)

	// A note must not be dropped silently when nothing can save it.
	if w := patchAlert(s, alert.ID, `{"status":"RESOLVED","note":"why"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unsaved note: %d", w.Code)
	}
	dir := t.TempDir()
	reviews, err := core.OpenAlertReviews(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.engine.Reviews = reviews
	if w := patchAlert(s, alert.ID, `{"status":"FALSE_POSITIVE","note":"backup job"}`); w.Code != http.StatusOK {
		t.Fatalf("review: %d %s", w.Code, w.Body)
	}
	w := httptest.NewRecorder()
	s.handleAlertReviews(w, httptest.NewRequest(http.MethodGet, "/api/v1/alerts/reviews", nil))
	var got struct{ Reviews []core.AlertReview }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Reviews) != 1 ||
		got.Reviews[0].Verdict != "FALSE_POSITIVE" || got.Reviews[0].Note != "backup job" || got.Reviews[0].ReviewerKind != "shared_key" {
		t.Fatalf("saved review: %v %s", err, w.Body)
	}

	// When the review cannot be written, the alert keeps its status.
	path := filepath.Join(dir, "alert-reviews.jsonl")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if w := patchAlert(s, alert.ID, `{"status":"RESOLVED"}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("failed save: %d", w.Code)
	}
	if now := s.engine.Pipeline.GetAlertByID(alert.ID); now.Status != core.AlertStatusFalsePositive {
		t.Fatalf("status changed without a saved review: %s", now.Status)
	}
}

func TestFailedAlertWebhookCanBeListedAndRetried(t *testing.T) {
	s := accessTestServer(t)
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer refused.Close()
	d := core.NewWebhookDispatcher(zerolog.Nop(), core.WebhookRetryConfig{QueueSize: 4, Workers: 1, CircuitBreaker: 100})
	defer d.Stop()
	s.engine.AlertWebhooks = d
	id := d.Enqueue(refused.URL, map[string]any{}, nil)
	for deadline := time.Now().Add(10 * time.Second); len(d.GetDeadLetters(0)) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("delivery did not fail")
		}
	}
	w := httptest.NewRecorder()
	s.handleEnforceWebhookDeadLetters(w, httptest.NewRequest(http.MethodGet, "/api/v1/enforce/webhooks/dead-letters", nil))
	if !strings.Contains(w.Body.String(), id) {
		t.Fatalf("failed alert webhook is not listed: %s", w.Body)
	}
	w = httptest.NewRecorder()
	s.handleEnforceWebhookRetry(w, httptest.NewRequest(http.MethodPost, "/api/v1/enforce/webhooks/retry/"+id, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
}
