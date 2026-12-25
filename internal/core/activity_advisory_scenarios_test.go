package core

import (
	"github.com/rs/zerolog"
	"testing"
)

// First-party, authored acceptance cases, not held-out labels or a published
// estimate of detection quality. Check links only in a two-record fictional
// exporter, without alerts, a bus, a provider, actions or an operator identity.
func TestActivityAdvisoryScenarioCards(t *testing.T) {
	type pair struct {
		truth string
		x, y  map[string]string
	}
	base := func() map[string]string {
		return map[string]string{"tenant_id": "fictional-library", "host_id": "fictional-kiosk", "workload_id": "fictional-index"}
	}
	var trials []struct {
		name string
		p    pair
	}
	trial := func(name, truth string, setup func(a, b map[string]string)) {
		a, b := base(), base()
		setup(a, b)
		trials = append(trials, struct {
			name string
			p    pair
		}{name, pair{truth, a, b}})
	}
	request := func(a, b map[string]string) { a["request_id"], b["request_id"] = "fic-lookup", "fic-lookup" }
	process := func(a, b map[string]string) {
		for _, m := range []map[string]string{a, b} {
			m["process_id"] = "17"
			m["process_start_time"] = "2026-06-01T00:00:00Z"
		}
	}
	trial("shared_local_request", "related", request)
	trial("shared_local_process_instance", "related", process)
	trial("explicit_same_local_run", "related", func(a, b map[string]string) {
		for _, m := range []map[string]string{a, b} {
			m["agent_id"] = "fic-sorter"
			m["run_id"] = "fic-index-6"
		}
	})
	trial("recycled_pid", "separate", func(a, b map[string]string) { process(a, b); b["process_start_time"] = "2026-06-02T00:00:00Z" })
	trial("same_display_address_different_request", "separate", func(a, b map[string]string) { a["request_id"] = "fic-a"; b["request_id"] = "fic-b" })
	trial("same_request_different_tenant", "separate", func(a, b map[string]string) { request(a, b); b["tenant_id"] = "fic-other-library" })
	trial("same_request_different_workload", "separate", func(a, b map[string]string) { request(a, b); b["workload_id"] = "fic-payroll" })
	trial("unverified_request_across_hosts", "unknown", func(a, b map[string]string) { request(a, b); b["host_id"] = "fic-replacement-kiosk" })
	trial("missing_workload", "unknown", func(a, b map[string]string) { request(a, b); delete(b, "workload_id") })
	trial("only_ip_and_time", "unknown", func(a, b map[string]string) {})
	for _, sc := range trials {
		t.Run(sc.name, func(t *testing.T) {
			for _, reverse := range []bool{false, true} {
				c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
				makeE := func(id, kind string, d map[string]string) *SecurityEvent {
					e := NewSecurityEvent("calendar", kind, SeverityInfo, "fictional")
					e.ID = id
					e.SourceIP = "192.0.2.12"
					for k, v := range d {
						e.Details[k] = v
					}
					return e
				}
				a := makeE("rec-a", "process_start", sc.p.x)
				b := makeE("rec-b", "http_request", sc.p.y)
				if reverse {
					a, b = b, a
				}
				c.Observe(a)
				c.Observe(b)
				c.Observe(b)
				s := c.Status().Activity
				if (s.Total != 0) != (sc.p.truth == "related") || s.Total > 1 {
					t.Fatalf("order=%v truth=%s groups=%d", reverse, sc.p.truth, s.Total)
				}
				if s.Total == 1 && (s.Groups[0].Provenance != "reported" || s.Groups[0].Samples != 2) {
					t.Fatal("evidence unexpectedly strengthened")
				}
			}
		})
	}
}
