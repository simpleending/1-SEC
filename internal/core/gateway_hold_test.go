package core

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkloadAutomaticHold(t *testing.T) {
	now := time.Now()
	grants := []OperationGrant{{"job", "catalog", "read", now.Add(time.Hour), 1}, {"job", "other", "read", now.Add(time.Hour), 4}, {"admin", "catalog", "read", now.Add(time.Hour), 4}}
	cfg := ManagementAccessConfig{AllowedSources: []string{"192.0.2.5"}, AllowedOperators: []string{"job", "admin"}, RequireGrants: true, Grants: grants, Holds: []GatewayHoldRule{{"calendar", "job", 90, 2}}}
	p, err := NewManagementAccessPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	p.holds["job"].now = clock
	for _, w := range p.grants {
		w.now = clock
	}
	req := ManagementAccessRequest{"192.0.2.5", "job", true, "catalog", "read"}
	if !p.Admit(req).Allowed {
		t.Fatal("first denied")
	}
	bad := req
	bad.IdentityVerified = false
	for range 10 {
		p.Check(req)
		p.Admit(bad)
	}
	if p.Admit(req).Reason != "operation_rate_limited" || p.GatewayHolds()[0].State != "ready" {
		t.Fatal("untrusted calls counted")
	}
	p.Admit(req)
	initial := p.GatewayHolds()[0]
	if initial.State != "paused" || initial.Trigger != "rate_denials" || initial.Denied != 0 {
		t.Fatal(initial)
	}
	req.Target = "other"
	if p.Admit(req).Reason != "workload_paused" {
		t.Fatal("another grant admitted")
	}
	admin := req
	admin.Operator = "admin"
	admin.Target = "catalog"
	if !p.Admit(admin).Allowed {
		t.Fatal("unrelated principal affected")
	}
	now = now.Add(90 * time.Second)
	if !p.Admit(req).Allowed || p.GatewayHolds()[0].State != "expired" {
		t.Fatal("expiry failed")
	}
	if _, err := p.ChangeGatewayHold(GatewayHoldCommand{"calendar", initial.Revision, "release"}); err == nil {
		t.Fatal("expired revision reusable")
	}
	rev := p.GatewayHolds()[0].Revision
	var n atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if _, err := p.ChangeGatewayHold(GatewayHoldCommand{"calendar", rev, "pause"}); err == nil {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Fatal("not atomic")
	}
	for _, invalid := range []GatewayHoldRule{{"", "job", 30, 0}, {"label", "unknown", 30, 0}, {"label", "job", 0, 0}, {"label", "job", 301, 0}, {"label", "job", 30, 1}, {"label", "job", 30, 101}} {
		cfg.Holds = []GatewayHoldRule{invalid}
		if _, err := NewManagementAccessPolicy(cfg); err == nil {
			t.Fatal("invalid hold accepted", invalid)
		}
	}
}
