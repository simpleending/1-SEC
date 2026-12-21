package core

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOperationGrantsBounded(t *testing.T) {
	now := time.Now()
	g := OperationGrant{"team/report", "catalog", "read", now.Add(2 * time.Minute), 3}
	cfg := ManagementAccessConfig{AllowedOperators: []string{g.Operator}, AllowedSources: []string{"192.0.2.2"}, RequireGrants: true}
	req := ManagementAccessRequest{"192.0.2.2", g.Operator, true, g.Target, g.Action}
	if _, err := NewManagementAccessPolicy(ManagementAccessConfig{AllowedOperators: cfg.AllowedOperators, AllowedSources: cfg.AllowedSources, Grants: []OperationGrant{g}}); err == nil {
		t.Fatal("ambiguous grant opt in")
	}
	p, err := NewManagementAccessPolicy(cfg)
	if err != nil || p.Admit(req).Allowed {
		t.Fatal("empty grants must deny", err)
	}
	cfg.Grants = []OperationGrant{g, g}
	if _, err = NewManagementAccessPolicy(cfg); err == nil {
		t.Fatal("duplicate grant")
	}
	cfg.Grants = cfg.Grants[:1]
	p, err = NewManagementAccessPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.grants[operation{g.Operator, g.Target, g.Action}].now = func() time.Time { return now }
	for i := 0; i < 30; i++ {
		if !p.Check(req).Allowed {
			t.Fatal("observation consumed budget")
		}
	}
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Go(func() {
			if p.Admit(req).Allowed {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 3 {
		t.Fatal(allowed.Load())
	}
	now = now.Add(time.Minute)
	if !p.Admit(req).Allowed {
		t.Fatal("window did not recover")
	}
	now = g.Expires
	if p.Admit(req).Reason != "grant_expired" {
		t.Fatal("expiry boundary")
	}
}
