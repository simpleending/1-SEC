package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/apifortress"
)

func TestListOfAPIRoutes(t *testing.T) {
	engine := testEngine()
	server := newTestServer(engine)
	ask := func(method string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.server.Handler.ServeHTTP(rec, authedReq(httptest.NewRequest(method, "/api/v1/apis", nil)))
		return rec
	}
	if rec := ask(http.MethodGet); rec.Code != http.StatusNotFound {
		t.Errorf("without the module: %d", rec.Code)
	}
	module := apifortress.New()
	if err := engine.Registry.Register(module); err != nil {
		t.Fatal(err)
	}
	if rec := ask(http.MethodGet); rec.Code != http.StatusOK {
		t.Errorf("before the start: %d", rec.Code)
	}
	engine.Config.Bus.DataDir = t.TempDir()
	if err := module.Start(t.Context(), nil, nil, engine.Config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = module.Stop() })
	event := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, "request")
	event.Details = map[string]any{"method": "GET", "path": "/a/7?q=secret", "status_code": 200}
	_ = module.HandleEvent(event)
	rec := ask(http.MethodGet)
	var list core.APIRouteList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Routes) != 1 || list.Routes[0].Path != "/a/{id}" || list.Routes[0].Parameters[0] != "q" {
		t.Errorf("%v: %s", err, rec.Body.String())
	}
	if rec := ask(http.MethodPost); rec.Code < 400 {
		t.Errorf("POST: %d", rec.Code)
	}
}
