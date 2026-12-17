package aiengine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestEngineDashboardStatusRequiresCurrentAccountAndRealNamedRegistry(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Cloud.Enabled, cfg.Cloud.RemoteCommandsEnabled, cfg.RustEngine.Enabled = false, false, false
	cfg.Audit.Enabled, cfg.AuditReceiver.Enabled, cfg.Sensors.Enabled = false, false, false
	cfg.Enforcement = nil
	cfg.Operators = core.OperatorConfig{Enabled: true, StateDir: t.TempDir()}
	cfg.Server.APIKeys = []string{"fictional-local-bootstrap"}
	engine, err := core.NewEngine(cfg) // no Start, provider call, or socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Shutdown() })
	spec := core.OperatorSpec{ID: "fixture-viewer", Role: "viewer", ExpiresAt: time.Now().Add(time.Hour)}
	_, token, err := engine.Operators.Enroll(spec)
	if err != nil {
		t.Fatal(err)
	}
	actor, ok := engine.Operators.Authenticate(token)
	if !ok {
		t.Fatal("ephemeral native viewer did not authenticate")
	}

	now := time.Now().UTC()
	grant := statusReadGrant{
		scope:    statusInstall{tenant: strings.Repeat("a", 64), instance: strings.Repeat("b", 64), epoch: statusEpoch{6}},
		operator: actor.ID, id: statusEpoch{7}, epoch: statusEpoch{8}, permission: statusReadPermission,
	}
	done := make(chan struct{})
	currentAccount, accountOnline := grant, true
	account := dashboardAccountView{done: done, with: func(ctx context.Context, g statusReadGrant, mark func(statusReadGrant) bool) bool {
		return accountOnline && ctx.Err() == nil && g == grant && mark(currentAccount)
	}}
	routes := [2]statusRoute{{generation: 1}, {generation: 1}}
	source := func() ([2]statusRoute, bool) { return routes, true }
	if newEngineDashboardStatus(engine, actor, grant, now.Add(time.Minute), time.Now, dashboardAccountView{}, source) != nil {
		t.Fatal("local named operator alone created dashboard membership")
	}
	link := newEngineDashboardStatus(engine, actor, grant, now.Add(time.Minute), time.Now, account, source)
	if link == nil || !link.projection.configure(statusTriage, statusConfig{route: routes[0], mode: statusOff}) ||
		!link.projection.configure(statusDeepAnalysis, statusConfig{route: routes[1], mode: statusOff}) {
		t.Fatal("explicit known two-purpose setup failed")
	}
	out, view, ok := link.readView(context.Background(), 1, grant, nil)
	if !ok || !view.active() || out.Rows[0].Status != "unconfigured" || out.Rows[1].Status != "unconfigured" {
		t.Fatal("ordinary read-only principal did not get exact local rules-only status")
	}
	encoded, err := json.Marshal(out)
	if err != nil || strings.Contains(string(encoded), actor.ID) ||
		strings.Contains(string(encoded), actor.CredentialID) || strings.Contains(string(encoded), grant.scope.tenant) {
		t.Fatal("projection serialized private viewer binding")
	}
	currentAccount.scope.instance = strings.Repeat("c", 64)
	if result, _, ok := link.readView(context.Background(), 1, grant, &view); ok || result.SchemaVersion != 0 {
		t.Fatal("foreign account installation returned cached local status")
	}
	currentAccount, accountOnline = grant, false
	if result, _, ok := link.readView(context.Background(), 1, grant, &view); ok || result.SchemaVersion != 0 {
		t.Fatal("unavailable account authority returned real or fake status")
	}
	accountOnline = true
	_, _, err = engine.Operators.Rotate(actor.ID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal("could not retire fixture-local credential")
	}
	if result, _, ok := link.readView(context.Background(), 1, grant, &view); ok || result.SchemaVersion != 0 || view.active() {
		t.Fatal("a confirmed retired local credential preserved cached view or its signal")
	}
	close(done)
	if _, _, ok := link.readView(context.Background(), 1, grant, nil); ok {
		t.Fatal("lost account view lease allowed a fresh local read")
	}
}

func TestEngineDashboardStatusAccountSignalClearsIndependentOfMinuteExpiry(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Cloud.Enabled, cfg.Cloud.RemoteCommandsEnabled, cfg.RustEngine.Enabled = false, false, false
	cfg.Audit.Enabled, cfg.AuditReceiver.Enabled, cfg.Sensors.Enabled = false, false, false
	cfg.Enforcement = nil
	cfg.Operators = core.OperatorConfig{Enabled: true, StateDir: t.TempDir()}
	cfg.Server.APIKeys = []string{"fictional-local-bootstrap"}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Shutdown() })
	actor, _, err := engine.Operators.Enroll(core.OperatorSpec{ID: "fixture-viewer", Role: "viewer", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	grant := statusReadGrant{
		scope:    statusInstall{tenant: strings.Repeat("a", 64), instance: strings.Repeat("b", 64), epoch: statusEpoch{6}},
		operator: actor.ID, id: statusEpoch{7}, epoch: statusEpoch{8}, permission: statusReadPermission,
	}
	routes := [2]statusRoute{{generation: 1}, {generation: 1}}
	now := time.Now().UTC()
	link := newEngineDashboardStatus(engine, actor, grant, now.Add(time.Minute), func() time.Time { return now },
		dashboardAccountView{done: done, with: func(_ context.Context, current statusReadGrant, mark func(statusReadGrant) bool) bool {
			return mark(current)
		}}, func() ([2]statusRoute, bool) { return routes, true })
	if link == nil || !link.projection.configure(statusTriage, statusConfig{route: routes[0], mode: statusOff}) ||
		!link.projection.configure(statusDeepAnalysis, statusConfig{route: routes[1], mode: statusOff}) {
		t.Fatal("fixture did not establish exact read binding")
	}
	snap, view, ok := link.readView(context.Background(), 1, grant, nil)
	if !ok || !view.active() {
		t.Fatal("fixture view unavailable")
	}
	close(done)
	if view.active() || !snap.freshAt(now) {
		t.Fatal("existing view did not clear on independent loss while still inside its minute age")
	}
}
