package core

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// OperationGrant is an exact, expiring ceiling on an already authenticated
// identity. Names should include tenant and tool where relevant.
type OperationGrant struct {
	Operator  string    `yaml:"operator"`
	Target    string    `yaml:"target"`
	Action    string    `yaml:"action"`
	Expires   time.Time `yaml:"expires"`
	PerMinute int       `yaml:"per_minute"`
}
type operation struct{ operator, target, action string }
type operationWindow struct {
	mu      sync.Mutex
	expires time.Time
	recent  []time.Time
	next    int
	now     func() time.Time
}

func (p *ManagementAccessPolicy) compileGrants(cfg ManagementAccessConfig) error {
	if !cfg.RequireGrants {
		if cfg.Grants != nil {
			return fmt.Errorf("management_access.grants requires require_grants: true")
		}
		return nil
	}
	if !p.Configured() || len(cfg.Grants) > 1024 {
		return fmt.Errorf("management_access grants require configured operators and sources and at most 1024 entries")
	}
	p.grants = make(map[operation]*operationWindow)
	total := 0
	for i, g := range cfg.Grants {
		k := operation{g.Operator, g.Target, g.Action}
		for _, v := range []string{k.operator, k.target, k.action} {
			if v == "" || strings.TrimSpace(v) != v || len(v) > 256 || strings.ContainsAny(v, "*\r\n\x00") {
				return fmt.Errorf("management_access.grants[%d] requires exact names", i)
			}
		}
		if !p.operators[k.operator] || p.grants[k] != nil || g.Expires.IsZero() || g.PerMinute < 1 || g.PerMinute > 6000 {
			return fmt.Errorf("management_access.grants[%d] requires a unique allowed operation, expiration and per_minute between 1 and 6000", i)
		}
		total += g.PerMinute
		if total > 100000 {
			return fmt.Errorf("management_access total per_minute exceeds 100000")
		}
		p.grants[k] = &operationWindow{expires: g.Expires, recent: make([]time.Time, g.PerMinute), now: time.Now}
	}
	return nil
}

func (g *operationWindow) check(admit bool) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if !now.Before(g.expires) {
		return "grant_expired"
	}
	if !admit {
		return ""
	}
	if now.Sub(g.recent[g.next]) < time.Minute {
		return "operation_rate_limited"
	}
	g.recent[g.next] = now
	g.next = (g.next + 1) % len(g.recent)
	return ""
}
