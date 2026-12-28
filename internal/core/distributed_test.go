package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func distributedExample(ip, tenant string) *Alert {
	return observed("identity_monitor", ip, map[string]any{"tenant_id": tenant, "principal_id": "example-principal", "user_id": "example-user", "account_id": "example-account"})
}
func TestDistributedScopeAndPrivacy(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 64)
	c := NewThreatCorrelator(zerolog.Nop(), p, nil)
	p.AddHandler(func(a *Alert) { c.Ingest(a); _ = c.Status() })
	var wg sync.WaitGroup
	for i := 1; i <= 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Ingest(distributedExample(fmt.Sprintf("2001:db8::%x", i), "example-tenant"))
		}()
	}
	wg.Wait()
	alerts := p.GetAlerts(SeverityInfo, 64)
	if len(alerts) != 1 || c.Status().DistributedAdvisories != 1 {
		t.Fatalf("unexpected total %d", len(alerts))
	}
	a := alerts[0]
	if a.Type != "distributed_finding" || !a.ObservationOnly || a.Sensor != nil || a.Severity != SeverityMedium || a.Metadata["source_count"] != 3 || a.Metadata["linked_by"] != "principal" || a.Metadata["source_ip"] != nil {
		t.Fatal("unsafe summary")
	}
	if ids, ok := a.Metadata["related_alert_ids"].([]string); !ok || len(ids) != 3 {
		t.Fatal("no finding references")
	}
	data, _ := json.Marshal(alerts)
	for _, value := range []string{"example-", "2001:db8"} {
		if strings.Contains(string(data), value) {
			t.Fatal("identity disclosed")
		}
	}
	b, _ := json.Marshal(c.Status())
	if strings.Contains(string(b), "example-") {
		t.Fatal("status disclosed scope")
	}
	for _, w := range c.entityAlerts {
		if len(w.alerts) > 32 {
			t.Fatal("unbounded history")
		}
	}
}
func TestDistributedAdvisoryLimits(t *testing.T) {
	for _, tc := range []string{"normal", "duplicate", "mapped", "invalid", "loopback", "tenant", "unscoped", "unidentified", "blank", "wrong kind", "other module", "medium", "expired", "future", "duplicate parent", "no principal", "single user", "account"} {
		t.Run(tc, func(t *testing.T) {
			reports := []*Alert{distributedExample("192.0.2.1", "t"), distributedExample("192.0.2.2", "t"), distributedExample("192.0.2.3", "t")}
			last := reports[2]
			switch tc {
			case "duplicate":
				last.Metadata["source_ip"] = "192.0.2.1"
			case "mapped":
				last.Metadata["source_ip"] = "::ffff:192.0.2.1"
			case "invalid":
				last.Metadata["source_ip"] = "office"
			case "loopback":
				last.Metadata["source_ip"] = "::1"
			case "tenant":
				reports[2] = distributedExample("192.0.2.3", "other")
			case "unscoped", "unidentified", "blank", "no principal", "single user", "account":
				for i := range reports {
					data := map[string]any{"tenant_id": "t"}
					switch tc {
					case "unscoped":
						delete(data, "tenant_id")
						data["user_id"] = "u"
					case "unidentified":
						data["user_id"] = "unknown"
					case "blank":
						data["tenant_id"] = " "
						data["user_id"] = "u"
					case "no principal":
						data["host_id"] = "host"
					case "single user":
						data["user_id"] = "u"
					case "account":
						data["account_id"] = "a"
					}
					reports[i] = observed("identity_monitor", fmt.Sprintf("192.0.2.%d", i+1), data)
				}
			case "wrong kind":
				last.Type = "other"
			case "other module":
				last.Module = "other"
			case "medium":
				last.Severity = SeverityMedium
			case "expired":
				reports[0].Timestamp = time.Now().Add(-16 * time.Minute)
			case "future":
				last.Timestamp = time.Now().Add(time.Hour)
			case "duplicate parent":
				last.Metadata["parent_event_id"] = reports[0].Metadata["parent_event_id"]
			}
			got := correlated(t, reports...)
			want := 0
			if tc == "normal" || tc == "single user" || tc == "account" {
				want = 1
			}
			if len(got) != want {
				t.Fatalf("wanted %d got %d", want, len(got))
			}
		})
	}
}
func TestDistributedTenantIsolation(t *testing.T) {
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		a := observed("auth_fortress", "192.0.2.1", map[string]any{"tenant_id": "a", "user_id": "u"})
		b := observed("network_guardian", ip, map[string]any{"tenant_id": "b", "user_id": "u"})
		if got := correlated(t, a, b); len(got) != 0 {
			t.Fatal("mixed tenants")
		}
		b = observed("network_guardian", ip, map[string]any{"tenant_id": "a", "user_id": "u"})
		if got := correlated(t, a, b); len(got) != 1 {
			t.Fatal("lost same-tenant chain")
		}
	}
}

func TestDistributedSeparateFindingsAndWindow(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 64)
	c := NewThreatCorrelator(zerolog.Nop(), p, nil)
	group := func(kind string) {
		for i := 1; i <= 3; i++ {
			a := distributedExample(fmt.Sprintf("192.0.2.%d", i), "t")
			a.Type = kind
			c.Ingest(a)
		}
	}
	group("first")
	group("first")
	group("second")
	if c.Status().DistributedAdvisories != 2 {
		t.Fatal("one type suppressed another or repeated")
	}
	for _, w := range c.entityAlerts {
		w.lastSeen = time.Now().Add(-16 * time.Minute)
	}
	group("first")
	if c.Status().DistributedAdvisories != 3 {
		t.Fatal("expired advisory suppressed a new one")
	}
}
