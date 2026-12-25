package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/1sec-project/1sec/internal/core"
)

type reviewedAlert struct {
	*core.Alert
	Reviews []core.AlertReview `json:"reviews"`
}

// saveReview stores the decision before the alert's status changes. Without
// alerts.review_dir a status change works as before and a note is refused, so
// nobody believes an unsaved note was kept.
func (s *Server) saveReview(r *http.Request, id string, verdict core.AlertStatus, note string) (int, error) {
	if s.engine.Reviews == nil {
		if note != "" {
			return http.StatusBadRequest, errors.New("notes need alerts.review_dir in the engine configuration")
		}
		return 0, nil
	}
	alert := s.engine.Pipeline.GetAlertByID(id)
	if alert == nil {
		return http.StatusNotFound, errors.New("alert not found")
	}
	review := core.AlertReview{AlertID: alert.ID, Module: alert.Module, Type: alert.Type, Severity: alert.Severity.String(),
		Verdict: verdict.String(), Note: note, Reviewer: "shared write key", ReviewerKind: "shared_key"}
	if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
		review.Reviewer, review.ReviewerKind = info.ID, "operator"
	}
	err := s.withGatewayPermission(r, core.PermissionAlerts, func() error { return s.engine.Reviews.Add(review) })
	switch {
	case errors.Is(err, core.ErrReviewNote):
		return http.StatusBadRequest, err
	case errors.Is(err, core.ErrOperatorPermission):
		return http.StatusForbidden, err
	case err != nil:
		s.logger.Error().Err(err).Msg("alert review could not be saved")
		return http.StatusInternalServerError, errors.New("the review could not be saved, so the alert was not changed")
	}
	return 0, nil
}

func (s *Server) handleAlertReviews(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if s.engine.Reviews == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "reviews": []core.AlertReview{}})
		return
	}
	limit := 100
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
		limit = min(n, 1000)
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "available": s.engine.Reviews.Available(), "reviews": s.engine.Reviews.Recent(limit)})
}
