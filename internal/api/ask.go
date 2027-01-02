package api

import (
	"encoding/json"
	"net/http"
	"time"
)

const askPath = "/api/v1/ask"

// handleAsk handles POST /api/v1/ask. The connected AI model turns a question
// into the filter of a search. Nothing is searched here: the client does that
// with the filter and its own key.
func (s *Server) handleAsk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var in struct {
		Question   string `json:"question"`
		ShowPrompt bool   `json:"show_prompt"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", `the body must be {"question": "...", "show_prompt": true or false}`)
		return
	}
	explainer := s.readyExplainer(w)
	if explainer == nil {
		return
	}
	s.allowSlowAnswer(w, explainer.Wait())
	var modules []string
	for _, module := range s.engine.Registry.All() {
		modules = append(modules, module.Name())
	}
	out := explainer.AskSearch(r.Context(), s.engine.Pipeline, modules, in.Question, in.ShowPrompt)
	if !in.ShowPrompt {
		s.logger.Info().Str("connection", out.Connection).Bool("answered", out.Usable).
			Str("reason", out.Reason).Msg("a person asked an AI model for a search filter")
	}
	writeJSON(w, http.StatusOK, out)
}

// allowSlowAnswer gives a model on a small computer, or a mail server, longer
// than the limits of this server. The read deadline counts too: when it passes, the request is
// cancelled.
func (s *Server) allowSlowAnswer(w http.ResponseWriter, wait time.Duration) {
	control, until := http.NewResponseController(w), time.Now().Add(wait+10*time.Second)
	if control.SetReadDeadline(until) != nil || control.SetWriteDeadline(until) != nil {
		s.logger.Debug().Msg("this connection keeps the short time limit")
	}
}
