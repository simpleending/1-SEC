package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestWebhookStatsShowAlertOutputs(t *testing.T) {
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir, cfg.Alerts.EnableConsole = t.TempDir(), false
	cfg.Server.APIKeys = []string{"test-key"}
	cfg.Alerts.Outputs = []core.OutputConfig{{Name: "siem", Type: "syslog", Address: receiver.LocalAddr().String(), Protocol: "udp"}}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.AlertOutputs.Stop()
	engine.Pipeline.Process(core.NewAlert(core.NewSecurityEvent("test", "test", core.SeverityHigh, "x"), "x", "y"))
	_ = receiver.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := receiver.ReadFrom(make([]byte, 1<<16)); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(engine)
	var answer struct {
		Outputs []map[string]any `json:"outputs"`
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		rec := httptest.NewRecorder()
		server.server.Handler.ServeHTTP(rec, authReq(httptest.NewRequest(http.MethodGet, "/api/v1/enforce/webhooks/stats", nil)))
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || len(answer.Outputs) != 1 {
			t.Fatal(rec.Code, rec.Body)
		}
		if answer.Outputs[0]["sent"] == 1.0 || time.Now().After(deadline) {
			break
		}
	}
	got := answer.Outputs[0]
	if got["name"] != "siem" || got["sent"] != 1.0 || got["waiting"] != 0.0 || got["failed"] != 0.0 || got["dropped"] != 0.0 {
		t.Fatalf("%v", got)
	}
}
