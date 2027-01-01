package api

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/auth"
)

func TestPasswordCheck(t *testing.T) {
	hash := "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
	file := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(file, []byte(hash+":9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ask := func(settings map[string]any, body string, with bool) (int, string) {
		engine := testEngineWithAuth("test-key")
		f := auth.New()
		if err := engine.Registry.Register(f); err != nil {
			t.Fatal(err)
		}
		engine.Config.Modules[auth.ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
		if err := f.Start(t.Context(), nil, engine.Pipeline, engine.Config); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Stop() })
		r := httptest.NewRequest("POST", "/api/v1/passwords/check", strings.NewReader(body))
		if with {
			r = authedReq(r)
		}
		w := httptest.NewRecorder()
		newTestServer(engine).server.Handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	on := map[string]any{"leaked_passwords": map[string]any{"hash_file": file}}
	for name, tc := range map[string]struct {
		settings map[string]any
		body     string
		key      bool
		code     int
		want     string
	}{
		"found":     {on, `{"hash":"` + strings.ToLower(hash) + `"}`, true, 200, `"answer":"found"`},
		"not found": {on, `{"hash":"` + strings.Repeat("0", 40) + `"}`, true, 200, `"answer":"not_found"`},
		"password":  {on, `{"hash":"hunter2"}`, true, 400, "never the password"},
		"no JSON":   {on, `hash`, true, 400, "invalid_body"},
		"off":       {nil, `{"hash":"` + hash + `"}`, true, 503, "not_enabled"},
		"no key":    {on, `{"hash":"` + hash + `"}`, false, 401, ""},
	} {
		if code, body := ask(tc.settings, tc.body, tc.key); code != tc.code || !strings.Contains(body, tc.want) || strings.Contains(body, "hunter2") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
}
