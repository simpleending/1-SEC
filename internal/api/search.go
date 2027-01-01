package api

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// handleEvents takes a new event, or looks through the stored ones.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.searchEvents(w, r)
		return
	}
	s.handleIngestEvent(w, r)
}

func (s *Server) searchEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	filter, err := core.ParseSearch(r.URL.Query(), time.Now(), 50)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	if s.engine.Bus == nil {
		writeError(w, http.StatusServiceUnavailable, "events_unavailable", "the event store is not available")
		return
	}
	events, searched, err := s.engine.Bus.SearchEvents(r.Context(), filter, core.ConfiguredSecretValues(s.engine.Config))
	if err != nil {
		if !errors.Is(err, core.ErrSearchRequest) && !errors.Is(err, core.ErrSearchBusy) {
			s.logger.Warn().Err(err).Msg("event search failed")
		}
		writeSearchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "total": len(events), "searched": searched})
}

// The list without a filter keeps its old form for existing programs.
func isAlertSearch(r *http.Request) bool {
	for name := range r.URL.Query() {
		if name != "limit" && name != "min_severity" && slices.Contains(core.SearchParams(), name) {
			return true
		}
	}
	return false
}

func (s *Server) searchAlerts(w http.ResponseWriter, r *http.Request) {
	filter, err := core.ParseSearch(r.URL.Query(), time.Now(), 100)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	alerts, searched, err := s.engine.Pipeline.SearchAlerts(filter)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts, "total": len(alerts), "searched": searched})
}

func writeSearchError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrSearchRequest):
		writeError(w, http.StatusBadRequest, "invalid_search", err.Error())
	case errors.Is(err, core.ErrSearchBusy):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "search_busy", err.Error())
	case errors.Is(err, core.ErrSearchSlow):
		writeError(w, http.StatusServiceUnavailable, "search_slow", err.Error())
	default:
		writeError(w, http.StatusServiceUnavailable, "search_failed", "the event store could not be read; the engine log names the reason")
	}
}
