package api

import (
	"github.com/1sec-project/1sec/internal/exposure"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExposureLocalVisibilityAndImports(t *testing.T) {
	e := testEngine()
	e.Config.Exposure = exposure.Config{Enabled: true, Tenant: "sample-team", Assets: []exposure.AssetConfig{{ID: "sample-node", Kind: "host"}}}
	m, err := exposure.Open(e.Config.Exposure, t.TempDir(), exposure.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	e.Exposure = m
	e.Config.Server.ReadOnlyKeys = []string{"fixture-read"}
	s := NewServer(e)
	check := func(method, path, key, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr, r.Host = "127.0.0.1:3000", "127.0.0.1:1780"
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: want %d got %d: %s", method, path, want, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	body := "{\"tenant\":\"sample-team\",\"asset\":\"sample-node\",\"format\":\"npm-lock\",\"observed_at\":\"" + time.Now().UTC().Format(time.RFC3339) + "\",\"complete\":true,\"document\":{\"lockfileVersion\":3,\"packages\":{\"node_modules/sample\":{\"version\":\"1.0.0\"}}}}"
	check("GET", exposurePath, "", "", 401)
	check("POST", exposurePath+"/inventory", "fixture-read", body, 403)
	check("POST", exposurePath+"/inventory", "test-key", strings.Replace(body, "sample-team", "other-team", 1), 400)
	check("POST", exposurePath+"/inventory", "test-key", body, 200)
	data := check("GET", exposurePath+"/components?limit=1", "fixture-read", "", 200)
	if !strings.Contains(data, "sample-node") {
		t.Fatal(data)
	}
	check("GET", exposurePath+"/components?limit=0", "fixture-read", "", 400)
	e.Config.Server.APIKeys = nil
	e.Config.Server.ReadOnlyKeys = nil
	check("GET", exposurePath, "", "", 401)
	cfg := check("GET", "/api/v1/config", "", "", 200)
	if strings.Contains(cfg, "sample-node") || strings.Contains(cfg, "sample-team") {
		t.Fatal("general config exposed enrollment")
	}
}
