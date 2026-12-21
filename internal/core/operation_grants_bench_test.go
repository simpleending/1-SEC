package core

import (
	"testing"
	"time"
)

// Benchmark decisions with a fixed clock and controlled replenishment.
// This excludes I/O, identity verification and the downstream operation.
func BenchmarkOperationDecision(b *testing.B) {
	now := time.Now()
	req := ManagementAccessRequest{Operator: "job", SourceIP: "192.0.2.4", IdentityVerified: true, Target: "team/catalog", Action: "read"}
	p, err := NewManagementAccessPolicy(ManagementAccessConfig{AllowedOperators: []string{req.Operator}, AllowedSources: []string{req.SourceIP}, RequireGrants: true, Grants: []OperationGrant{{Operator: req.Operator, Target: req.Target, Action: req.Action, Expires: now.AddDate(10, 0, 0), PerMinute: 6000}}})
	if err != nil {
		b.Fatal(err)
	}
	window := p.grants[operation{req.Operator, req.Target, req.Action}]
	window.now = func() time.Time { return now }
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if i == len(window.recent) {
			now = now.Add(time.Minute)
			i = 0
		}
		if d := p.Admit(req); !d.Allowed {
			b.Fatal(d.Reason)
		}
		i++
	}
}
