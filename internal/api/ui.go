package api

import (
	"net/http"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const dataPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// Apply the same restrictive policy to API, authentication and error responses.
func responsePolicy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", dataPolicy)
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), display-capture=(), payment=()")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleDashboardAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if info, ok := r.Context().Value(operatorContextKey{}).(core.OperatorInfo); ok {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]interface{}{"scope": "operator", "operator": info, "permissions": core.PermissionsForRole(info.Role)})
		return
	}
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if key == "" {
		key = r.Header.Get("X-API-Key")
	}
	scope := s.engine.Config.ValidateAPIKey(key)
	if scope == "" {
		scope = "read"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"scope": scope})
}
