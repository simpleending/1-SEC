package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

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

// handleAlertExplain handles POST /api/v1/alerts/{id}/explain. It asks the
// connected AI model about one alert and changes nothing.
func (s *Server) handleAlertExplain(w http.ResponseWriter, r *http.Request, id string) {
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
	alert := s.engine.Pipeline.GetAlertByID(id)
	if alert == nil {
		writeError(w, http.StatusNotFound, "alert_not_found", "alert not found")
		return
	}
	explainer := s.explainer()
	if explainer == nil {
		writeError(w, http.StatusConflict, "not_available", "the module ai_analysis_engine is off, or its alert_explain settings are wrong; 1sec config --validate tells more")
		return
	}
	// A model on a small computer needs longer than the limits of this server.
	// The read deadline counts too: when it passes, the request is cancelled.
	control, until := http.NewResponseController(w), time.Now().Add(explainer.Wait()+10*time.Second)
	if control.SetReadDeadline(until) != nil || control.SetWriteDeadline(until) != nil {
		s.logger.Debug().Msg("this connection keeps the short time limit")
	}
	out := explainer.Explain(r.Context(), s.engine.Pipeline, alert, in.ShowPrompt)
	if !in.ShowPrompt {
		s.logger.Info().Str("alert_id", alert.ID).Str("connection", out.Connection).Bool("answered", out.Usable).
			Str("reason", out.Reason).Msg("a person asked an AI model to explain an alert")
	}
	writeJSON(w, http.StatusOK, out)
}
