package aiengine

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

func TestProtectedParentProviderStatusOnActualReadPipe(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Enforcement, cfg.RustEngine.Enabled, cfg.Cloud.Enabled, cfg.Cloud.RemoteCommandsEnabled = nil, false, false, false
	cfg.Audit.Enabled, cfg.AuditReceiver.Enabled, cfg.Sensors.Enabled = false, false, false
	cfg.Operators = core.OperatorConfig{Enabled: true, StateDir: t.TempDir()}
	cfg.Server.APIKeys = []string{"fixture-only-native-registry-bootstrap"}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Shutdown() })
	enroll := func(id, role string) core.OperatorInfo {
		info, _, err := engine.Operators.Enroll(core.OperatorSpec{ID: id, Role: role, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	writer, viewer := enroll("fixture-status-writer", "administrator"), enroll("fixture-status-viewer", "viewer")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	now := time.Now().UTC()
	scope := dashboardauthority.Scope{Tenant: strings.Repeat("a", 64), Instance: strings.Repeat("b", 64), Incarnation: [16]byte{1}}
	plan := dashboardauthority.Plan{Scope: scope, Epoch: 7, LocalApproved: true, LocalLoss: make(chan struct{}),
		Writer: writer, Viewer: viewer, ExpiresAt: now.Add(time.Minute), Now: func() time.Time { return time.Now().UTC() }}
	for i := range plan.Claims {
		plan.Claims[i] = dashboardauthority.AccountClaim{Scope: scope, Subject: [16]byte{2}, Session: [16]byte{3}, Revision: [16]byte{4},
			NamedOperator: viewer.ID, Permission: dashboardauthority.Permission(i + 1), ExpiresAt: now.Add(2 * time.Minute)}
	}
	plan.Claims[0].NamedOperator = writer.ID
	parent, err := dashboardauthority.New(ctx, engine, plan, providerParentBroker{make(chan struct{}), plan.Claims})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	lease := parent.Lease(dashboardauthority.ProviderStatusRead)
	triage, deep := fixtureStatusRoute("llama_cpp", 8), fixtureStatusRoute("openai", 9)
	var routes atomic.Pointer[[2]statusRoute]
	routes.Store(&[2]statusRoute{triage, deep})
	status, grant := newParentDashboardStatus(engine, viewer, lease, func() ([2]statusRoute, bool) { return *routes.Load(), true })
	if status == nil || !status.projection.configure(statusTriage, statusConfig{triage, statusReady, "fixture-private-alias"}) ||
		!status.projection.configure(statusDeepAnalysis, statusConfig{deep, statusOff, ""}) {
		t.Fatal("isolated native status source missing")
	}
	read := newParentStatusPipeReader(status, grant, lease)
	if read == nil || len(read(ctx, parent.Lease(dashboardauthority.FleetRead)).Body) != 0 ||
		newParentStatusPipeReader(status, grant, parent.Lease(dashboardauthority.FleetRead)) != nil {
		t.Fatal("status source crossed independent read purposes")
	}
	fromChild, request := io.Pipe()
	response, toChild := io.Pipe()
	defer request.Close()
	defer response.Close()
	done := make(chan error, 1)
	go func() { done <- parent.ServeReadPipeWithStatus(ctx, fromChild, toChild, read) }()
	bodyReader := bufio.NewReader(response)
	ask := func(seq int, permission dashboardauthority.Permission, phase string) []json.RawMessage {
		t.Helper()
		id := fmt.Sprintf("%064x", seq)
		frame, _ := json.Marshal([]any{"1sec-protected-read-v1", seq, id, permission, phase})
		if _, err := request.Write(append(frame, '\n')); err != nil {
			t.Fatal("protected request did not reach the native source")
		}
		raw, err := bodyReader.ReadBytes('\n')
		var reply []json.RawMessage
		if err != nil || json.Unmarshal(raw, &reply) != nil || len(reply) != 8 ||
			string(reply[2]) != "\""+id+"\"" || string(reply[4]) != "\""+phase+"\"" {
			t.Fatal("invalid protected response framing")
		}
		return reply
	}
	deny := func(reply []json.RawMessage) bool {
		return string(reply[5]) == "\"denied\"" && string(reply[6]) == "null" && string(reply[7]) == "0"
	}
	if !deny(ask(1, dashboardauthority.ProviderStatusRead, "reply")) {
		t.Fatal("a reply without a pinned status generation was authorized")
	}
	if string(ask(2, dashboardauthority.ProviderStatusRead, "read")[5]) != "\"current\"" {
		t.Fatal("current named metadata was unavailable")
	}
	statusFrame := ask(3, dashboardauthority.ProviderStatusRead, "status")
	var parts []json.RawMessage
	var snapshot statusSnapshotV1
	if string(statusFrame[5]) != "\"current\"" || json.Unmarshal(statusFrame[6], &parts) != nil || len(parts) != 2 ||
		json.Unmarshal(parts[1], &snapshot) != nil || snapshot.SchemaVersion != 1 || snapshot.Source.Kind != "local_engine" ||
		snapshot.Rows[0].Purpose != "triage" || snapshot.Rows[0].Status != "configured_untested" ||
		snapshot.Rows[0].ConfiguredModel != nil || snapshot.Rows[0].EffectiveModel != nil ||
		snapshot.Rows[0].Evidence.LastObservedAt != nil || snapshot.Rows[0].Usage.Kind != "unknown" ||
		snapshot.Rows[1].Purpose != "deep_analysis" || snapshot.Rows[1].Status != "unconfigured" ||
		snapshot.Rows[1].Provider != nil || strings.Contains(string(parts[1]), "fixture-private-alias") ||
		strings.Contains(string(parts[1]), "route_revision") || strings.Contains(string(parts[1]), "key_revision") {
		t.Fatal("invalid real typed configuration projection, fabricated evidence or raw data")
	}
	if string(ask(4, dashboardauthority.ProviderStatusRead, "reply")[5]) != "\"current\"" {
		t.Fatal("unchanged status authorization failed")
	}
	deep.generation++
	routes.Store(&[2]statusRoute{triage, deep})
	if !deny(ask(5, dashboardauthority.ProviderStatusRead, "reply")) {
		t.Fatal("late status reply survived a native route-generation change")
	}
	if !status.projection.configure(statusDeepAnalysis, statusConfig{deep, statusReady, openAISyntheticModel}) ||
		!deny(ask(6, dashboardauthority.ProviderStatusRead, "status")) {
		t.Fatal("old child status pipe rebound to a new native config")
	}
	if string(ask(7, dashboardauthority.FleetRead, "read")[5]) != "\"current\"" {
		t.Fatal("status-source loss damaged independent Fleet read eligibility")
	}
	if engine.Bus != nil || engine.ResponseEngine != nil {
		t.Fatal("projection cannot start runtime, enforcement, or transport")
	}
	_ = request.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("native protected read channel failed to drain")
		}
	case <-ctx.Done():
		t.Fatal("native protected read channel failed to close")
	}
}
