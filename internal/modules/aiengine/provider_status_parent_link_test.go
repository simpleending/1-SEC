package aiengine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

type providerParentBroker struct {
	done   chan struct{}
	claims [3]dashboardauthority.AccountClaim
}

func (b providerParentBroker) Done() <-chan struct{} { return b.done }
func (b providerParentBroker) WithCurrent(_ context.Context, ask dashboardauthority.AccountClaim,
	mark func(dashboardauthority.AccountClaim) bool) bool {
	return mark(b.claims[ask.Permission-1])
}

func TestProtectedParentProvidersOnlyReadCurrentPurposeGenerations(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Enforcement, cfg.RustEngine.Enabled, cfg.Cloud.Enabled, cfg.Cloud.RemoteCommandsEnabled = nil, false, false, false
	cfg.Audit.Enabled, cfg.AuditReceiver.Enabled, cfg.Sensors.Enabled = false, false, false
	cfg.Operators = core.OperatorConfig{Enabled: true, StateDir: t.TempDir()}
	cfg.Server.APIKeys = []string{"fixture-local-bootstrap-only"}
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
	viewer := enroll("fixture-viewer", "viewer")
	writer := enroll("fixture-writer", "administrator")
	now := time.Now().UTC()
	scope := dashboardauthority.Scope{Tenant: strings.Repeat("a", 64), Instance: strings.Repeat("b", 64), Incarnation: [16]byte{3}}
	p := dashboardauthority.Plan{Scope: scope, Epoch: 2, LocalApproved: true, LocalLoss: make(chan struct{}),
		Writer: writer, Viewer: viewer, ExpiresAt: now.Add(time.Minute), Now: func() time.Time { return now }}
	for i := range p.Claims {
		p.Claims[i] = dashboardauthority.AccountClaim{Scope: scope, Subject: [16]byte{6}, Session: [16]byte{4}, Revision: [16]byte{5},
			Permission: dashboardauthority.Permission(i + 1), NamedOperator: viewer.ID, ExpiresAt: now.Add(2 * time.Minute)}
	}
	p.Claims[0].NamedOperator, p.Claims[0].Session = writer.ID, [16]byte{9}
	broker := providerParentBroker{make(chan struct{}), p.Claims}
	ctx := t.Context()
	parent, err := dashboardauthority.New(ctx, engine, p, broker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.Retire)
	triage := fixtureStatusRoute("llama_cpp", 2)
	deep := fixtureStatusRoute("openai", 3)
	current := [2]statusRoute{triage, deep}
	reads := 0
	fetch := func() ([2]statusRoute, bool) { reads++; return current, true }
	if bridge, _ := newParentDashboardStatus(engine, viewer, parent.Lease(dashboardauthority.FleetRead), fetch); bridge != nil {
		t.Fatal("Fleet read authority authorized provider status")
	}
	bridge, grant := newParentDashboardStatus(engine, viewer, parent.Lease(dashboardauthority.ProviderStatusRead), fetch)
	if bridge == nil || !bridge.projection.configure(statusTriage, statusConfig{triage, statusReady, "C:/private/fictional-alias"}) ||
		!bridge.projection.configure(statusDeepAnalysis, statusConfig{deep, statusOff, ""}) {
		t.Fatal("trusted read adapter did not attach exact configured purposes")
	}
	snap, view, ok := bridge.readView(ctx, 1, grant, nil)
	if !ok || !view.active() || reads != 1 ||
		snap.Rows[0].Status != "configured_untested" || snap.Rows[0].ConfiguredModel != nil ||
		snap.Rows[0].Evidence.LastObservedAt != nil || snap.Rows[0].Usage.Kind != "unknown" ||
		snap.Rows[1].Status != "unconfigured" {
		t.Fatal("a read invented provider reachability, exported an alias, or accessed another purpose")
	}
	deep.generation++
	current[1] = deep
	if got, _, ok := bridge.readView(ctx, 1, grant, &view); ok || got.SchemaVersion != 0 {
		t.Fatal("late deep-analysis configuration could still present stale scoped status")
	}
	if !bridge.projection.configure(statusDeepAnalysis, statusConfig{deep, statusReady, openAISyntheticModel}) || view.active() {
		t.Fatal("purpose generation change did not invalidate exposed view")
	}
	second, v2, ok := bridge.readView(ctx, 1, grant, nil)
	if !ok || second.Rows[1].Status != "configured_untested" || second.Rows[1].Evidence.LastObservedAt != nil {
		t.Fatal("fresh scoped read looked like an executed probe")
	}
	parent.Retire()
	if v2.active() || reads != 3 {
		t.Fatal("parent loss or unrequested probe state was not respected")
	}
	if snap, _, ok := bridge.readView(ctx, 1, grant, &v2); ok || snap.SchemaVersion != 0 {
		t.Fatal("retired parent preserved provider view data")
	}
}
