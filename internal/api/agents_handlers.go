package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
)

func (s *Server) agentModule(w http.ResponseWriter) *aicontainment.Containment {
	w.Header().Set("Cache-Control", "no-store")
	mod, _ := s.engine.Registry.Get(aicontainment.ModuleName)
	c, ok := mod.(*aicontainment.Containment)
	if !ok || !s.engine.Config.IsModuleEnabled(aicontainment.ModuleName) {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the module ai_containment is not running")
		return nil
	}
	return c
}

// handleAgents lists the sessions and pauses of agents that use the hook or the
// MCP gateway.
func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if c := s.agentModule(w); c != nil {
		writeJSON(w, http.StatusOK, c.Agents(r.URL.Query().Get("agent"), r.URL.Query().Get("session")))
	}
}

// handleAgentCall answers the hook or the gateway before a tool call runs.
func (s *Server) handleAgentCall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if s.engine.Config.Sensors.RequireSensorIngest {
		writeError(w, http.StatusForbidden, "sensor_required", "this engine requires individual sensor credentials for HTTP events")
		return
	}
	c := s.agentModule(w)
	if c == nil {
		return
	}
	var call aicontainment.AgentCall
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if decoder.Decode(&call) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "expected one agent call within 1 MB")
		return
	}
	verdict, event, err := c.DecideAgentCall(call)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.engine.Bus.PublishEvent(event); err != nil {
		s.logger.Error().Err(err).Msg("an agent call was answered, but its event was lost")
	}
	writeJSON(w, http.StatusOK, verdict)
}

func (s *Server) handleAgentPause(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Agent   string `json:"agent"`
		Session string `json:"session"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	c := s.agentChange(w, r, &request)
	if c == nil {
		return
	}
	var pause aicontainment.AgentPause
	err := s.withGatewayPermission(r, core.PermissionPolicies, func() (err error) {
		pause, err = c.PauseAgent(request.Agent, request.Session, request.Minutes, request.Reason)
		return err
	})
	if s.agentChangeFailed(w, err) {
		return
	}
	s.logger.Info().Str("agent", core.PlainText(pause.Agent, 256)).Msg("agent paused")
	writeJSON(w, http.StatusOK, map[string]any{"pause": pause, "known": c.KnowsAgent(pause.Agent, pause.Session)})
}

func (s *Server) handleAgentResume(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Agent   string `json:"agent"`
		Session string `json:"session"`
	}
	c := s.agentChange(w, r, &request)
	if c == nil {
		return
	}
	lifted := 0
	err := s.withGatewayPermission(r, core.PermissionPolicies, func() (err error) {
		lifted, err = c.ResumeAgent(request.Agent, request.Session)
		return err
	})
	if s.agentChangeFailed(w, err) {
		return
	}
	if lifted == 0 {
		writeError(w, http.StatusNotFound, "not_paused", "this agent or session is not paused")
		return
	}
	s.logger.Info().Str("agent", core.PlainText(request.Agent, 256)).Msg("agent resumed")
	writeJSON(w, http.StatusOK, map[string]any{"lifted": lifted})
}

func (s *Server) agentChange(w http.ResponseWriter, r *http.Request, request any) *aicontainment.Containment {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return nil
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(request) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "provide agent, and if you like session")
		return nil
	}
	return s.agentModule(w)
}

func (s *Server) agentChangeFailed(w http.ResponseWriter, err error) bool {
	if errors.Is(err, core.ErrOperatorPermission) {
		writeOperatorError(w, err)
	} else if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	}
	return err != nil
}
