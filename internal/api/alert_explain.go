package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

const explainSuffix = "/explain"

func isExplainPath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/alerts/") && strings.HasSuffix(strings.TrimSuffix(path, "/"), explainSuffix)
}

func (s *Server) explainer() *aiengine.AlertExplainer {
	mod, _ := s.engine.Registry.Get(aiengine.ModuleName)
	engine, _ := mod.(*aiengine.Engine)
	if engine == nil {
		return nil
	}
	return engine.Explainer()
}

// readyExplainer answers the request itself when there is none.
func (s *Server) readyExplainer(w http.ResponseWriter) *aiengine.AlertExplainer {
	explainer := s.explainer()
	if explainer == nil {
		writeError(w, http.StatusConflict, "not_available", "the module ai_analysis_engine is off, or its alert_explain settings are wrong; 1sec config --validate tells more")
	}
	return explainer
}

// handleAlertExplain handles POST /api/v1/alerts/{id}/explain. It asks the
// connected AI model about one alert and changes nothing.
func (s *Server) handleAlertExplain(w http.ResponseWriter, r *http.Request, id string) {
	s.handleExplain(w, r, func() (explainFunc, bool) {
		alert := s.engine.Pipeline.GetAlertByID(id)
		if alert == nil {
			writeError(w, http.StatusNotFound, "alert_not_found", "alert not found")
			return nil, false
		}
		return func(ctx context.Context, x *aiengine.AlertExplainer, showPrompt bool) aiengine.Explanation {
			return x.Explain(ctx, s.engine.Pipeline, alert, showPrompt)
		}, true
	})
}

// handleIncidentExplain handles POST /api/v1/incidents/{id}/explain.
func (s *Server) handleIncidentExplain(w http.ResponseWriter, r *http.Request, x *core.Incidents, id string) {
	s.handleExplain(w, r, func() (explainFunc, bool) {
		incident, ok := x.Get(id)
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", core.ErrNoIncident.Error())
			return nil, false
		}
		return func(ctx context.Context, x *aiengine.AlertExplainer, showPrompt bool) aiengine.Explanation {
			return x.ExplainIncident(ctx, s.engine.Pipeline, incident, showPrompt)
		}, true
	})
}

type explainFunc func(ctx context.Context, x *aiengine.AlertExplainer, showPrompt bool) aiengine.Explanation

// handleExplain reads the request, and find answers it itself when there is nothing to explain.
func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request, find func() (explainFunc, bool)) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var in struct {
		ShowPrompt bool `json:"show_prompt"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", `the body must be {"show_prompt": true or false}`)
		return
	}
	explain, found := find()
	if !found {
		return
	}
	explainer := s.readyExplainer(w)
	if explainer == nil {
		return
	}
	s.allowSlowAnswer(w, explainer.Wait())
	out := explain(r.Context(), explainer, in.ShowPrompt)
	if !in.ShowPrompt {
		kind, id := "alert", out.AlertID
		if out.Incident != nil {
			kind, id = "incident", out.Incident.ID
		}
		s.logger.Info().Str(kind+"_id", id).Str("connection", out.Connection).Bool("answered", out.Usable).
			Str("reason", out.Reason).Msg("a person asked an AI model to explain an " + kind)
	}
	writeJSON(w, http.StatusOK, out)
}
