package network

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// loudest runs the records through a fresh module and returns the highest
// severity raised for each alert type.
func loudest(t *testing.T, events []*core.SecurityEvent, every time.Duration) map[string]core.Severity {
	t.Helper()
	got := map[string]core.Severity{}
	synctest.Test(t, func(t *testing.T) {
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		defer g.Stop()
		time.Sleep(25 * time.Hour)
		for _, e := range events {
			if err := g.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			time.Sleep(every)
		}
		synctest.Wait()
		cp.mu.Lock()
		defer cp.mu.Unlock()
		for _, a := range cp.alerts {
			if old, ok := got[a.Type]; !ok || a.Severity > old {
				got[a.Type] = a.Severity
			}
		}
	})
	return got
}

func netEvent(kind, from, to string, details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("sensor", kind, core.SeverityInfo, "record")
	e.SourceIP, e.DestIP = from, to
	for key, value := range details {
		e.Details[key] = value
	}
	return e
}

func repeated(n int, build func(i int) *core.SecurityEvent) []*core.SecurityEvent {
	events := make([]*core.SecurityEvent, n)
	for i := range events {
		events[i] = build(i)
	}
	return events
}

func loud(got map[string]core.Severity, kind string) bool {
	s, ok := got[kind]
	return ok && s >= core.SeverityMedium
}

func quiet(t *testing.T, name string, got map[string]core.Severity) {
	t.Helper()
	for kind, severity := range got {
		if severity >= core.SeverityMedium {
			t.Errorf("%s: %s %s", name, severity, kind)
		}
	}
}

func TestManyWeakServiceTicketsInAnySpelling(t *testing.T) {
	ticket := func(kind string, fields func(i int) map[string]any) []*core.SecurityEvent {
		return repeated(12, func(i int) *core.SecurityEvent { return netEvent(kind, "10.4.1.9", "10.4.0.2", fields(i)) })
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"request records": ticket("network_request", func(i int) map[string]any {
			return map[string]any{"protocol": "kerberos", "ticket_type": "service_ticket", "etype": float64(23), "spn": fmt.Sprintf("HTTP/app%d.lab.example", i), "user": "m.ode"}
		}),
		"windows 4769": ticket("kerberos_event", func(i int) map[string]any {
			return map[string]any{"event_id": "4769", "TicketEncryptionType": "0x17", "ServiceName": fmt.Sprintf("svc_app%d", i), "TargetUserName": "m.ode@LAB.EXAMPLE"}
		}),
	} {
		if !loud(loudest(t, events, time.Second), "kerberoasting") {
			t.Errorf("%s: not reported", name)
		}
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"computer accounts of an old domain": ticket("kerberos_event", func(i int) map[string]any {
			return map[string]any{"event_id": "4769", "ticket_encryption_type": "0x17", "service_name": fmt.Sprintf("FILE%02d$", i)}
		}),
		"strong tickets": ticket("network_request", func(i int) map[string]any {
			return map[string]any{"auth_protocol": "kerberos", "ticket_type": "TGS", "encryption_type": "aes256-cts", "service_name": fmt.Sprintf("HTTP/app%d", i)}
		}),
		"one old program": ticket("network_request", func(i int) map[string]any {
			return map[string]any{"auth_protocol": "kerberos", "ticket_type": "TGS", "encryption_type": "RC4-HMAC", "service_name": "HTTP/old.lab.example"}
		}),
	} {
		quiet(t, name, loudest(t, events, time.Second))
	}
}

func TestDirectoryCopyByAnyName(t *testing.T) {
	for name, details := range map[string]map[string]any{
		"call name":         {"protocol": "dcerpc", "operation": "IDL_DRSGetNCChanges", "username": "t.weiss"},
		"interface id only": {"protocol": "msrpc", "interface_uuid": "e3514235-4b06-11d1-ab04-00c04fc2dcd2", "username": "t.weiss"},
		"right by its id":   {"operation": "control access 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"},
		"interface by name": {"rpc_interface": "drsuapi"},
	} {
		got := loudest(t, []*core.SecurityEvent{netEvent("network_request", "10.4.7.7", "10.4.0.2", details)}, 0)
		if !loud(got, "dcsync") {
			t.Errorf("%s: not reported", name)
		}
	}
	between := func(from, user string) []*core.SecurityEvent {
		return []*core.SecurityEvent{netEvent("network_request", from, "10.4.0.2", map[string]any{"protocol": "drsuapi", "technique": "DsGetNCChanges", "username": user})}
	}
	got := loudest(t, between("10.4.0.7", "LAB-DC3$"), 0)
	quiet(t, "two controllers", got)
	if _, ok := got["dcsync"]; !ok {
		t.Error("the copy between controllers is not on record")
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"a controller account from outside": between("93.184.20.9", "LAB-DC3$"),
		"a workstation account":             between("10.4.0.7", "PC-0412$"),
		"a person":                          between("10.4.0.7", "dc3"),
	} {
		if !loud(loudest(t, events, 0), "dcsync") {
			t.Errorf("%s: quiet", name)
		}
	}
	lookup := netEvent("network_request", "10.4.7.7", "10.4.0.2", map[string]any{"protocol": "drsuapi", "operation": "DsCrackNames", "username": "t.weiss"})
	quiet(t, "name lookup", loudest(t, []*core.SecurityEvent{lookup}, 0))

	// A computer that others ask for tickets copies with its own account.
	events := repeated(4, func(i int) *core.SecurityEvent {
		return netEvent("network_connection", fmt.Sprintf("10.4.3.%d", i), "10.4.0.3", map[string]any{"dest_port": 88, "protocol": "kerberos"})
	})
	events = append(events, netEvent("network_request", "10.4.0.3", "10.4.0.2", map[string]any{"protocol": "drsuapi", "operation": "DsGetNCChanges", "username": "DC-EAST$"}))
	quiet(t, "domain controller", loudest(t, events, time.Second))
}

func TestForgedTicketLifetimeInAnySpelling(t *testing.T) {
	for name, details := range map[string]map[string]any{
		"seconds as a number": {"ticket_type": "TGT", "ticket_lifetime": float64(200000000)},
		"words":               {"ticket_type": "TGT", "ticket_lifetime": "10 years"},
		"days":                {"ticket_type": "TGT", "ticket_lifetime_days": 400},
		"start and end":       {"ticket_type": "TGT", "ticket_start": "2026-03-01T08:00:00Z", "ticket_end": "2036-03-01T08:00:00Z"},
		"long renewal":        {"ticket_type": "TGT", "ticket_lifetime": "10h", "renew_lifetime": "3650d"},
	} {
		details["auth_protocol"], details["username"], details["encryption_type"] = "kerberos", "adm.root", "0x17"
		got := loudest(t, []*core.SecurityEvent{netEvent("network_request", "10.4.9.9", "10.4.0.2", details)}, 0)
		if !loud(got, "golden_ticket") {
			t.Errorf("%s: not reported", name)
		}
	}
	for name, details := range map[string]map[string]any{
		"the usual ticket":        {"ticket_type": "TGT", "ticket_lifetime": float64(36000), "renew_lifetime": "7d"},
		"first sign-in asks 2037": {"ticket_type": "AS-REQ", "valid_from": "2026-03-01T08:00:00Z", "valid_until": "2037-09-13T02:48:05Z"},
	} {
		details["auth_protocol"] = "kerberos"
		quiet(t, name, loudest(t, []*core.SecurityEvent{netEvent("network_request", "10.4.9.9", "10.4.0.2", details)}, 0))
	}
}

// Windows takes any spelling, so one forged ticket stays one alert.
func TestForgedTicketOfOneAccountIsOneAlert(t *testing.T) {
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	for _, typed := range []string{"adm.root", "ADM.ROOT", "Adm.Root", "other"} {
		_ = g.HandleEvent(netEvent("network_request", "10.4.9.9", "10.4.0.2", map[string]any{"ticket_type": "TGT", "ticket_lifetime": "10 years", "auth_protocol": "kerberos", "username": typed}))
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	n := 0
	for _, a := range cp.alerts {
		if a.Type == "golden_ticket" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d alerts for two accounts", n)
	}
}

func TestLargeCopiesAreNoHeartbeat(t *testing.T) {
	copies := func(sent int, user, host string) []*core.SecurityEvent {
		return repeated(30, func(int) *core.SecurityEvent {
			return netEvent("network_connection", "10.7.0.12", "93.184.20.9", map[string]any{"protocol": "https", "dest_port": 443,
				"dest_host": host, "username": user, "bytes_out": float64(sent), "bytes_in": 700000})
		})
	}
	got := loudest(t, copies(900<<20, "bkp-veeam", "nightly.backup.vendor.example"), 10*time.Minute)
	quiet(t, "backup copies", got)
	if _, ok := got["c2_beaconing"]; !ok {
		t.Error("the regular copies are not on record")
	}
	if got := loudest(t, copies(900<<20, "j.lind", "files.unknown-place.example"), 10*time.Minute); !loud(got, "large_upload") {
		t.Errorf("large data to a new place: %v", got)
	}
	// The name of the place alone is too easy to choose.
	if got := loudest(t, copies(900<<20, "j.lind", "backup.unknown-place.example"), 10*time.Minute); !loud(got, "large_upload") {
		t.Errorf("a place named backup: %v", got)
	}
	if got := loudest(t, copies(600, "j.lind", "a.unknown-place.example"), 10*time.Minute); !loud(got, "c2_beaconing") {
		t.Errorf("small heartbeat: %v", got)
	}
}

func TestMonitoringPingsAndLoadTests(t *testing.T) {
	ping := func(name string) []*core.SecurityEvent {
		return repeated(400, func(i int) *core.SecurityEvent {
			return netEvent("network_flow", "10.7.9.4", fmt.Sprintf("10.7.1.%d", i%250), map[string]any{"protocol": "icmpv4", "bytes_out": 56, "bytes_in": 56, "service_name": name})
		})
	}
	quiet(t, "monitoring", loudest(t, ping("nagios check_ping"), 0))
	if !loud(loudest(t, ping(""), 0), "rate_limit") {
		t.Error("an unnamed ping sweep is quiet")
	}

	visits := func(from, host, agent string) []*core.SecurityEvent {
		return repeated(400, func(int) *core.SecurityEvent {
			e := netEvent("api_request", from, "", map[string]any{"headers": map[string]any{"Host": host}, "path": "/api/orders"})
			e.UserAgent = agent
			return e
		})
	}
	quiet(t, "load test", loudest(t, visits("10.7.8.8", "perftest.shop.example", "Apache-JMeter/5.6"), 0))
	for name, events := range map[string][]*core.SecurityEvent{
		"the same tool from outside":         visits("93.184.20.9", "perftest.shop.example", "Apache-JMeter/5.6"),
		"the same tool against the live one": visits("10.7.8.8", "www.shop.example", "Apache-JMeter/5.6"),
	} {
		if !loud(loudest(t, events, 0), "rate_limit") {
			t.Errorf("%s: quiet", name)
		}
	}
}

func TestKeyServiceRecordsAreNoTraffic(t *testing.T) {
	decrypts := func(kind, from string) []*core.SecurityEvent {
		return repeated(500, func(int) *core.SecurityEvent {
			return netEvent(kind, from, "", map[string]any{"component": "kms"})
		})
	}
	quiet(t, "own key service", loudest(t, decrypts("encryption_operation", "10.7.2.2"), 0))
	quiet(t, "own log lines", loudest(t, decrypts("log_entry", "10.7.2.2"), 0))
	if !loud(loudest(t, decrypts("encryption_operation", "93.184.20.9"), 0), "rate_limit") {
		t.Error("a public caller of the key service is quiet")
	}
}

func TestSoftwareRolloutAndWorm(t *testing.T) {
	copyTo := func(service, user, auth string, sent int) []*core.SecurityEvent {
		return repeated(70, func(i int) *core.SecurityEvent {
			return netEvent("network_connection", "10.7.6.6", fmt.Sprintf("10.8.3.%d", i), map[string]any{"protocol": "smb", "dest_port": 445,
				"service_name": service, "username": user, "auth_protocol": auth, "bytes_out": sent, "bytes_in": 9000})
		})
	}
	quiet(t, "rollout", loudest(t, copyTo("PDQ Deploy", `LAB\svc_pdq`, "kerberos", 80<<20), time.Second))
	for name, events := range map[string][]*core.SecurityEvent{
		"worm":                  copyTo("", `LAB\j.lind`, "ntlm", 3<<20),
		"worm calling itself":   copyTo("software distribution", `LAB\j.lind`, "kerberos", 3<<20),
		"stolen account, ntlm":  copyTo("SCCM", "svc-sccm", "ntlm", 3<<20),
		"reads from every host": copyTo("SCCM", "svc-sccm", "kerberos", 100),
	} {
		if !loud(loudest(t, events, time.Second), "share_sweep") {
			t.Errorf("%s: quiet", name)
		}
	}
}
