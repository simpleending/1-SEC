package api

import (
	"net/http"
	"strconv"

	"github.com/1sec-project/1sec/internal/core"
)

func (s *Server) handleEnforceBatching(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	batcher := s.engine.AlertBatcher
	if batcher == nil {
		batcher = core.NewAlertBatcher(s.logger, core.AlertBatcherConfig{}) // shows the defaults, switched off
	}
	s.writeEnforcementJSON(w, http.StatusOK, batcher.Stats())
}

func (s *Server) handleEnforceChains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	chains := map[string]*core.ActionChain{}
	if re := s.engine.ResponseEngine; re != nil {
		chains = re.Chains.GetChains()
	}
	s.writeEnforcementJSON(w, http.StatusOK, map[string]any{"chains": chains})
}

func (s *Server) handleEnforceChainRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	records := []*core.ChainExecutionRecord{}
	if re := s.engine.ResponseEngine; re != nil {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		records = re.Chains.GetRecords(limit)
	}
	s.writeEnforcementJSON(w, http.StatusOK, map[string]any{"records": records, "count": len(records)})
}
