package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestRustRuntimeReadinessDoesNotEquateLiveProcessWithDelivery(t *testing.T) {
	running := core.RustSidecarStatus{State: core.RustSidecarRunning, ProcessRunning: true}
	attached := core.RustMatchBridgeStatus{State: "attached"}
	for _, tc := range []struct {
		name, want      string
		enabled, online bool
		process         core.RustSidecarStatus
		delivery        core.RustMatchBridgeStatus
	}{
		{"disabled", "disabled", false, true, core.RustSidecarStatus{}, core.RustMatchBridgeStatus{}},
		{"starting", "process_not_ready", true, true, core.RustSidecarStatus{State: core.RustSidecarStarting}, attached},
		{"draining", "process_not_ready", true, true, core.RustSidecarStatus{State: core.RustSidecarDraining, ProcessRunning: true}, attached},
		{"disconnected", "broker_unavailable", true, false, running, attached},
		{"no receiver", "match_receiver_unavailable", true, true, running, core.RustMatchBridgeStatus{State: "unavailable"}},
		{"verification pending", "match_receiver_unverified", true, true, running, core.RustMatchBridgeStatus{State: "verification_pending"}},
		{"binding lost", "match_receiver_unverified", true, true, running, core.RustMatchBridgeStatus{State: "attachment_unverified"}},
		{"alert store", "alert_store_degraded", true, true, running, core.RustMatchBridgeStatus{State: "attached", AlertStoreUnavailable: true}},
		{"available, no receipt", "receiver_attached", true, true, running, attached},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := describeRustRuntime(tc.enabled, true, tc.online, tc.process, tc.delivery)
			if got.Readiness != tc.want {
				t.Fatalf("readiness=%q, want %q: %+v", got.Readiness, tc.want, got)
			}
			if got.Delivery.Persisted != 0 || !got.Delivery.LastPersisted.IsZero() {
				t.Fatal("a connected pipeline is not evidence a record was scanned")
			}
			wantCapture := "unverified"
			if !tc.enabled {
				wantCapture = "not_requested"
			}
			if got.CaptureVerification != wantCapture {
				t.Fatalf("capture verification=%q, want %q", got.CaptureVerification, wantCapture)
			}
		})
	}
}

func TestRustReadinessRoutesDoNotChangeLiveness(t *testing.T) {
	engine := testEngine()
	engine.Config.RustEngine.Enabled = true
	engine.Config.RustEngine.Capture.Enabled = true
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, engine.Logger)
	if err != nil {
		t.Fatal(err)
	}
	engine.Bus = bus
	t.Cleanup(func() { _ = bus.Close() })
	s := newTestServer(engine)
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/health", http.StatusServiceUnavailable},
		{"/live", http.StatusOK},
		{"/api/v1/rust", http.StatusOK},
	} {
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest(http.MethodGet, tc.path, nil)))
		if w.Code != tc.code {
			t.Fatalf("%s: status=%d want=%d body=%s", tc.path, w.Code, tc.code, w.Body)
		}
		if tc.path == "/health" {
			var response struct {
				Readiness string `json:"rust_readiness"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Readiness != "process_not_ready" {
				t.Fatalf("missing narrow Rust readiness: %s (%v)", w.Body, err)
			}
		}
		if tc.path == "/api/v1/rust" {
			var response struct {
				Status  string            `json:"status"`
				Runtime rustRuntimeHealth `json:"runtime"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Status != "stopped" ||
				response.Runtime.Readiness != "process_not_ready" || response.Runtime.CaptureVerification != "unverified" {
				t.Fatalf("missing legacy state or diagnostic distinction: %s (%v)", w.Body, err)
			}
		}
	}
}
