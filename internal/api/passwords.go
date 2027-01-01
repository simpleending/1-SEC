package api

import (
	"net/http"

	"github.com/1sec-project/1sec/internal/modules/auth"
)

// handlePasswordCheck tells an application whether a password is in a public
// leak. The application sends a hash. Neither the hash nor the answer is logged.
func (s *Server) handlePasswordCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	var req struct {
		Hash string `json:"hash"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid JSON body")
		return
	}
	mod, ok := s.engine.Registry.Get(auth.ModuleName)
	fortress, isFortress := mod.(*auth.Fortress)
	if !ok || !isFortress || !s.engine.Config.IsModuleEnabled(auth.ModuleName) {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the auth_fortress module is not running")
		return
	}
	answer, on, err := fortress.LeakedPassword(r.Context(), req.Hash)
	switch {
	case !on:
		writeError(w, http.StatusServiceUnavailable, "not_enabled", "set auth_fortress.settings.leaked_passwords to use this check")
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid_hash", err.Error())
	default:
		writeJSON(w, http.StatusOK, answer)
	}
}
