package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
	"github.com/rs/zerolog"
)

func deviceServer(t *testing.T, settings map[string]any) (*iot.Shield, func(method, path, body string, key bool) (int, string)) {
	t.Helper()
	engine := testEngine()
	engine.Config.Bus.DataDir = t.TempDir()
	engine.Config.Modules[iot.ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	module := iot.New()
	if err := engine.Registry.Register(module); err != nil {
		t.Fatal(err)
	}
	if err := module.Start(context.Background(), nil, core.NewAlertPipeline(zerolog.Nop(), 10), engine.Config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = module.Stop() })
	handler := newTestServer(engine).server.Handler
	return module, func(method, path, body string, key bool) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if key {
			authedReq(r)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
}

func TestDeviceRoutes(t *testing.T) {
	module, send := deviceServer(t, map[string]any{"device_list": true, "learn_contacts_days": 7})
	for _, from := range []string{"10.20.0.2", "10.20.0.3"} {
		event := core.NewSecurityEvent("sensor", "protocol_message", core.SeverityInfo, "order")
		event.SourceIP, event.DestIP = from, "10.20.0.10"
		event.Details["protocol"], event.Details["function_code"] = "modbus", 3
		if err := module.HandleEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/api/v1/devices/accept", "/api/v1/devices/forget"} {
		if code, _ := send("POST", path, `{"device":"10.20.0.10"}`, false); code != http.StatusUnauthorized {
			t.Errorf("%s without a key: %d", path, code)
		}
		if code, _ := send("GET", path, "", true); code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, code)
		}
		for _, body := range []string{"{", `{}`, `{"device":"a","more":1}`, `{"device":"a"}{}`} {
			if code, _ := send("POST", path, body, true); code != http.StatusBadRequest {
				t.Errorf("%s %s: %d", path, body, code)
			}
		}
		if code, _ := send("POST", path, `{"device":"10.20.0.99"}`, true); code != http.StatusNotFound {
			t.Errorf("%s for an unknown device: %d", path, code)
		}
		if permission, known := requiredPermission(path, "POST"); !known || permission != core.PermissionPolicies {
			t.Errorf("%s needs %q", path, permission)
		}
	}
	if permission, known := requiredPermission("/api/v1/devices", "GET"); !known || permission != core.PermissionRead {
		t.Error(permission)
	}
	view := func(query string) (v iot.DeviceView) {
		code, body := send("GET", "/api/v1/devices"+query, "", true)
		if err := json.Unmarshal([]byte(body), &v); err != nil || code != http.StatusOK {
			t.Fatal(code, body)
		}
		return v
	}
	if v := view(""); len(v.Devices) != 3 || v.Total != 3 || v.LearnDays != 7 {
		t.Errorf("%+v", v)
	}
	if v := view("?limit=2"); len(v.Devices) != 2 || v.Total != 3 {
		t.Errorf("%+v", v)
	}
	if v := view("?device=10.20.0.10"); len(v.Devices) != 1 || len(v.Devices[0].Talks) != 2 || !v.Devices[0].Learning {
		t.Errorf("%+v", v)
	}
	if code, body := send("POST", "/api/v1/devices/forget", `{"device":"10.20.0.10","partner":"10.20.0.3"}`, true); code != http.StatusOK || !strings.Contains(body, `"forgotten":1`) {
		t.Error(code, body)
	}
	if v := view("?device=10.20.0.10"); len(v.Devices[0].Talks) != 1 {
		t.Errorf("%+v", v)
	}
	for _, query := range []string{"?limit=0", "?limit=x", "?limit=20001"} {
		if code, _ := send("GET", "/api/v1/devices"+query, "", true); code != http.StatusBadRequest {
			t.Error(query, code)
		}
	}
	if code, _ := send("GET", "/api/v1/devices?device=nobody", "", true); code != http.StatusNotFound {
		t.Error(code)
	}
}

func TestDeviceRoutesWhenOff(t *testing.T) {
	_, send := deviceServer(t, nil)
	if code, body := send("GET", "/api/v1/devices", "", true); code != http.StatusConflict || !strings.Contains(body, "device_list: true") {
		t.Error(code, body)
	}
	if code, _ := send("POST", "/api/v1/devices/accept", `{"device":"x"}`, true); code != http.StatusConflict {
		t.Error(code)
	}
}
