package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
)

func TestInputEvidenceStatus(t *testing.T) {
	e := testEngine()
	m := cloudposture.New()
	if err := e.Registry.Register(m); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(e)
	for _, path := range []string{"/api/v1/status", "/api/v1/modules"} {
		m.RecordInput(core.InputState("fixture-never-export"))
		req := authedReq(httptest.NewRequest(http.MethodGet, path, nil))
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, req)
		if w.Code != 200 || strings.Contains(w.Body.String(), "fixture-never-export") {
			t.Fatal("status or label disclosure")
		}
		var body struct {
			Modules []struct {
				Input core.InputSummary `json:"input_summary"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Modules) != 1 {
			t.Fatal("bad response", err)
		}
		a := body.Modules[0].Input
		if a.Unavailable == 0 || a.LastReceipt == nil || a.Last != core.InputUnavailable {
			t.Fatal(a)
		}
	}
}
