package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const incidentsPath = "/api/v1/incidents"

// incidentRow is an incident in the list, with the number of its alerts.
type incidentRow struct {
	core.Incident
	Alerts     *struct{} `json:"alerts,omitempty"` // hides the long list
	AlertCount int       `json:"alert_count"`
}

func (s *Server) incidents(w http.ResponseWriter) *core.Incidents {
	if s.engine.Incidents == nil {
		writeError(w, http.StatusServiceUnavailable, "incidents_off", "incidents are switched off in the settings of this engine")
	}
	return s.engine.Incidents
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	x := s.incidents(w)
	if x == nil {
		return
	}
	state, limit := r.URL.Query().Get("state"), 50
	if state != "" && state != core.IncidentOpen && state != core.IncidentClosed {
		writeError(w, http.StatusBadRequest, "invalid_state", "state must be open or closed")
		return
	}
	if text := r.URL.Query().Get("limit"); text != "" {
		var err error
		if limit, err = strconv.Atoi(text); err != nil || limit < 1 || limit > 200 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be 1 to 200")
			return
		}
	}
	all := x.List(state)
	rows := make([]incidentRow, 0, len(all))
	for _, i := range all[:min(limit, len(all))] {
		rows = append(rows, incidentRow{Incident: i, AlertCount: i.AlertCount()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": rows, "total": len(all), "status": x.Status()})
}

// handleIncidentByID returns one incident, closes or reopens it, names who works on it, or asks the connected AI model about it.
func (s *Server) handleIncidentByID(w http.ResponseWriter, r *http.Request) {
	x := s.incidents(w)
	if x == nil {
		return
	}
	id, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, incidentsPath+"/"), "/")
	switch {
	case action == "" && r.Method == http.MethodGet:
		i, ok := x.Get(id)
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", core.ErrNoIncident.Error())
			return
		}
		writeJSON(w, http.StatusOK, i)
	case (action == "close" || action == "reopen" || action == "assign") && r.Method == http.MethodPost:
		s.changeIncident(w, r, x, id, action)
	case action == "explain":
		s.handleIncidentExplain(w, r, x, id)
	case action == "" || action == "close" || action == "reopen" || action == "assign":
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	default:
		writeError(w, http.StatusNotFound, "not_found", "there is no such page")
	}
}

func (s *Server) changeIncident(w http.ResponseWriter, r *http.Request, x *core.Incidents, id, action string) {
	var request struct {
		Note  string  `json:"note"`
		Owner *string `json:"owner"` // only with assign; empty for nobody
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil && !errors.Is(err, io.EOF) { // the body can be empty
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON: "+err.Error())
		return
	}
	if (action == "assign") != (request.Owner != nil) {
		writeError(w, http.StatusBadRequest, "invalid_owner", "assign needs an owner, and only assign takes one; an empty text means nobody")
		return
	}
	by := "shared write key"
	if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
		by = info.ID
	}
	var changed core.Incident
	err := s.withGatewayPermission(r, core.PermissionAlerts, func() (err error) {
		if action == "assign" {
			changed, err = x.Assign(id, *request.Owner, by, request.Note)
		} else {
			changed, err = x.Change(id, action == "close", by, request.Note)
		}
		return err
	})
	switch {
	case errors.Is(err, core.ErrOperatorPermission):
		writeError(w, http.StatusForbidden, "permission_denied", err.Error())
	case errors.Is(err, core.ErrNoIncident):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, core.ErrIncidentState):
		writeError(w, http.StatusConflict, "no_change", err.Error())
	case errors.Is(err, core.ErrIncidentNote):
		writeError(w, http.StatusBadRequest, "invalid_note", err.Error())
	case errors.Is(err, core.ErrIncidentOwner):
		writeError(w, http.StatusBadRequest, "invalid_owner", err.Error())
	default:
		reply := map[string]any{"incident": incidentRow{Incident: changed, AlertCount: changed.AlertCount()}}
		if err != nil {
			s.logger.Error().Err(err).Msg("incident changed in memory only")
			reply["warning"] = "the change counts now, but it can be lost: " + err.Error()
		}
		s.logger.Info().Str("incident", changed.ID).Str("state", changed.State).Str("owner", changed.Owner).Str("by", by).Msg("incident changed")
		writeJSON(w, http.StatusOK, reply)
	}
}
