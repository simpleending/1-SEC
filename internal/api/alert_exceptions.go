package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const exceptionsPath = "/api/v1/alerts/exceptions"

type exceptionReply struct {
	core.AlertException
	Conditions []core.ExceptionCondition `json:"conditions"`
}

func withConditions(list []core.AlertException) []exceptionReply {
	out := make([]exceptionReply, len(list))
	for i, e := range list {
		out[i] = exceptionReply{e, e.Conditions()}
	}
	return out
}

// handleAlertExceptions lists exceptions, shows what one for the alert ?like=ID
// would cover, or adds one.
func (s *Server) handleAlertExceptions(w http.ResponseWriter, r *http.Request) {
	x := s.engine.Pipeline.Exceptions()
	if x == nil {
		writeError(w, http.StatusServiceUnavailable, "exceptions_unavailable", "alert exceptions are not available in this engine")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if id := r.URL.Query().Get("like"); id != "" {
			s.proposeException(w, x, id)
			return
		}
		active, ended := x.List()
		writeJSON(w, http.StatusOK, map[string]any{"status": x.Status(), "exceptions": withConditions(active), "ended": withConditions(ended)})
	case http.MethodPost:
		var request core.ExceptionRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
		decoder.DisallowUnknownFields() // a mistyped condition would make the exception wider
		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_exception", "invalid JSON: "+err.Error())
			return
		}
		s.addException(w, r, x, request)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func (s *Server) proposeException(w http.ResponseWriter, x *core.AlertExceptions, id string) {
	alert := s.engine.Pipeline.GetAlertByID(id)
	if alert == nil {
		writeError(w, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	e, conditions, err := x.Propose(alert, core.ExceptionRequest{IncludeCritical: alert.Severity == core.SeverityCritical})
	reply := map[string]any{"exception": exceptionReply{e, conditions}, "possible": err == nil || errors.Is(err, core.ErrExceptionRisk),
		"needs_accept_risk": errors.Is(err, core.ErrExceptionRisk), "needs_include_critical": alert.Severity == core.SeverityCritical}
	if err != nil {
		reply["reason"] = err.Error()
	}
	writeJSON(w, http.StatusOK, reply)
}

func (s *Server) addException(w http.ResponseWriter, r *http.Request, x *core.AlertExceptions, request core.ExceptionRequest) {
	alert := s.engine.Pipeline.GetAlertByID(request.AlertID)
	if alert == nil {
		writeError(w, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	// It also switches the automatic response off for these alerts. For critical
	// ones that is a change of the policy.
	permission := core.PermissionAlerts
	if request.IncludeCritical {
		permission = core.PermissionPolicies
	}
	request.AuthorKind = "reported"
	if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
		request.Author, request.AuthorKind = info.ID, "operator"
	}
	var added core.AlertException
	var conditions []core.ExceptionCondition
	err := s.withGatewayPermission(r, permission, func() (err error) {
		added, conditions, err = x.Add(alert, request)
		return err
	})
	switch {
	case err == nil:
		s.logger.Warn().Str("exception", added.ID).Str("module", added.Module).Str("type", added.Type).Str("author", added.Author).
			Time("expires_at", added.ExpiresAt).Msg("alert exception added")
		writeJSON(w, http.StatusCreated, exceptionReply{added, conditions})
	case errors.Is(err, core.ErrOperatorPermission):
		message := err.Error()
		if request.IncludeCritical {
			message = "only an administrator can keep critical alerts quiet"
		}
		writeError(w, http.StatusForbidden, "permission_denied", message)
	case errors.Is(err, core.ErrExceptionRisk):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "needs_accept_risk": true, "conditions": conditions})
	case errors.Is(err, core.ErrExceptionRequest):
		writeError(w, http.StatusBadRequest, "invalid_exception", err.Error())
	default:
		s.logger.Error().Err(err).Msg("alert exception was not added")
		writeError(w, http.StatusInternalServerError, "exception_not_saved", "the exception was not added; the engine log names the reason")
	}
}

func (s *Server) handleAlertExceptionByID(w http.ResponseWriter, r *http.Request) {
	x := s.engine.Pipeline.Exceptions()
	if x == nil {
		writeError(w, http.StatusServiceUnavailable, "exceptions_unavailable", "alert exceptions are not available in this engine")
		return
	}
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	by := "shared write key"
	if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
		by = info.ID
	}
	var removed core.AlertException
	err := s.withGatewayPermission(r, core.PermissionAlerts, func() (err error) {
		removed, err = x.Remove(strings.TrimPrefix(r.URL.Path, exceptionsPath+"/"), by)
		return err
	})
	switch {
	case errors.Is(err, core.ErrOperatorPermission):
		writeError(w, http.StatusForbidden, "permission_denied", err.Error())
	case errors.Is(err, core.ErrNoException):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	default:
		reply := map[string]any{"status": "removed", "exception": removed}
		if err != nil {
			s.logger.Error().Err(err).Msg("alert exception removed in memory only")
			reply["warning"] = "it is off now, but the change could not be saved yet; the engine tries again"
		}
		s.logger.Info().Str("exception", removed.ID).Str("by", by).Msg("alert exception removed")
		writeJSON(w, http.StatusOK, reply)
	}
}
