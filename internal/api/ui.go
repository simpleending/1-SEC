package api

import (
	"embed"
	"net/http"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

//go:embed ui/index.html ui/app.js ui/style.css
var dashboardAssets embed.FS

func dashboardAsset(path string) (string, string) {
	switch path {
	case "/ui", "/ui/":
		return "ui/index.html", "text/html; charset=utf-8"
	case "/ui/app.js":
		return "ui/app.js", "text/javascript; charset=utf-8"
	case "/ui/style.css":
		return "ui/style.css", "text/css; charset=utf-8"
	default:
		return "", ""
	}
}

const dataPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// Apply the same privacy defaults to the UI, API and early responses from
// authentication, rate limiting and CORS. Only the UI loads browser assets.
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

// The shell contains no engine data or credentials. API requests retain normal auth.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	file, contentType := dashboardAsset(r.URL.Path)
	if file == "" {
		http.NotFound(w, r)
		return
	}
	data, err := dashboardAssets.ReadFile(file)
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Security-Policy", dataPolicy+"; script-src 'self'; style-src 'self'; connect-src 'self'")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Write(data)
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
