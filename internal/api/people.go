package api

import (
	"net/http"
	"strconv"

	"github.com/1sec-project/1sec/internal/core"
)

// handlePeople lists the persons with the most and strongest open alerts.
func (s *Server) handlePeople(w http.ResponseWriter, r *http.Request) {
	writeRisk(w, r, "people", s.engine.People)
}

// handleComputers does the same for the computers that alerts name.
func (s *Server) handleComputers(w http.ResponseWriter, r *http.Request) {
	writeRisk(w, r, "computers", s.engine.Computers)
}

func writeRisk(w http.ResponseWriter, r *http.Request, name string, risk *core.PersonRisk) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	limit := 20
	if text := r.URL.Query().Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be a number from 1 to 1000")
			return
		}
		limit = n
	}
	list, total, dropped := []core.PersonScore{}, 0, int64(0)
	if risk != nil {
		list, total, dropped = risk.PeopleToReview(limit)
	}
	writeJSON(w, http.StatusOK, map[string]any{name: list, "total": total, "dropped": dropped, "days": 7})
}
