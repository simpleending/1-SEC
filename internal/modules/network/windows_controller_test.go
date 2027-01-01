package network

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// controllerRecord is what the Windows event reader makes of a record of a
// domain controller.
func controllerRecord(kind, id, user, address string, more ...string) *core.SecurityEvent {
	e := core.NewSecurityEvent("collector", kind, core.SeverityInfo, "domain controller record")
	e.Source, e.SourceIP, e.ObservationOnly = "collector:windows", address, true
	e.Details["windows_event_id"], e.Details["event_id"], e.Details["username"], e.Details["reported_by"] = id, id, user, "windows"
	for i := 0; i+1 < len(more); i += 2 {
		e.Details[more[i]] = more[i+1]
	}
	return e
}

func directoryCopy(user, address string) *core.SecurityEvent {
	return controllerRecord("credential_access", "4662", user, address, "properties", "DS-Replication-Get-Changes-All", "domain", "SHOP")
}

func firstTicket(user, address, preAuth, encryption string) *core.SecurityEvent {
	return controllerRecord("kerberos_event", "4768", user, address, "ticket_type", "TGT", "service_name", "krbtgt", "pre_auth_type", preAuth, "encryption_type", encryption)
}

func serviceTicket(user, address, service, encryption string) *core.SecurityEvent {
	return controllerRecord("kerberos_event", "4769", user, address, "ticket_type", "TGS", "service_name", service, "encryption_type", encryption)
}

func controllerAlerts(t *testing.T, events ...*core.SecurityEvent) []string {
	t.Helper()
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	for _, e := range events {
		if err := g.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		out = append(out, a.Severity.String()+" "+a.Title)
	}
	return out
}

func TestDirectoryCopiedByAPerson(t *testing.T) {
	for name, events := range map[string][]*core.SecurityEvent{
		"no address in the record": {directoryCopy("ann", "")},
		"with the address":         {directoryCopy("ann", "10.0.0.7")},
		"again and again":          {directoryCopy("ann", ""), directoryCopy("ann", ""), directoryCopy("ann", "10.0.0.7")},
		"service account":          {directoryCopy("svc-backup", "10.0.0.7")},
		"administrator":            {directoryCopy("Administrator", "10.0.0.7")},
	} {
		if got := controllerAlerts(t, events...); fmt.Sprint(got) != "[CRITICAL DCSync Attack Detected]" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestControllersCopyEachOther(t *testing.T) {
	// Both controllers write their own log, and this engine reads both.
	quiet := []*core.SecurityEvent{writtenBy("dc02.shop.test", firstTicket("anna", "10.0.0.7", "0", "0x12")), writtenBy("DC03", serviceTicket("anna", "10.0.0.7", "svc", "0x12"))}
	first := len(controllerAlerts(t, quiet...))
	for range 20 {
		quiet = append(quiet, directoryCopy("DC02$", "10.0.0.2"), directoryCopy("DC03$", ""), directoryCopy("DC02$", "fe80::1"))
	}
	if got := controllerAlerts(t, quiet...); len(got) != first {
		t.Errorf("replication between controllers: %q", got)
	}
	// The account of a controller that copies from another computer was stolen.
	if got := controllerAlerts(t, append(quiet, directoryCopy("DC02$", "10.0.0.77"), directoryCopy("DC02$", "10.0.0.77"))...); len(got) != first+1 || got[first] != "HIGH Controller Account Used From Another Address" {
		t.Errorf("stolen controller account: %q", got)
	}
	// The sync to Entra ID copies password hashes every two minutes.
	sync := []*core.SecurityEvent{}
	for range 30 {
		sync = append(sync, directoryCopy("MSOL_0123456789ab", "10.0.0.9"))
	}
	if got := controllerAlerts(t, sync...); fmt.Sprint(got) != "[MEDIUM Directory Sync Account Copies Passwords]" {
		t.Errorf("sync account: %q", got)
	}
	if got := controllerAlerts(t, append(sync, directoryCopy("MSOL_0123456789ab", "10.0.0.66"))...); len(got) != 2 || !strings.HasPrefix(got[1], "CRITICAL DCSync") {
		t.Errorf("sync account from a new address: %q", got)
	}
}

func writtenBy(host string, e *core.SecurityEvent) *core.SecurityEvent {
	e.Details["host_id"] = host
	return e
}

// Any computer has an account that ends in $, so that sign proves nothing.
func TestUnknownComputerCopiesTheDirectory(t *testing.T) {
	const told = "[MEDIUM Password Hashes Copied By A Computer]"
	own := writtenBy("dc01.shop.test", directoryCopy("DC01$", "10.0.0.1"))
	if got := controllerAlerts(t, own, own); len(got) != 0 {
		t.Errorf("the controller that writes the log: %q", got)
	}
	var daily []*core.SecurityEvent
	for range 30 {
		daily = append(daily, writtenBy("dc01.shop.test", directoryCopy("LAPTOP7$", "10.0.0.7")))
	}
	if got := controllerAlerts(t, daily...); fmt.Sprint(got) != told {
		t.Errorf("an unknown computer: %q", got)
	}
	claims := map[string]*core.SecurityEvent{
		"a ticket for its own name": writtenBy("dc01.shop.test", serviceTicket("LAPTOP7$", "10.0.0.7", "LAPTOP7$", "0x12")),
		"its own ordinary log":      writtenBy("laptop7", controllerRecord("auth_success", "4624", "anna", "10.0.0.7")),
		"a record of a sensor":      writtenBy("laptop7", firstTicket("anna", "10.0.0.7", "2", "0x12")),
		"a record from elsewhere":   writtenBy("laptop7", firstTicket("anna", "10.0.0.7", "2", "0x12")),
	}
	claims["a record of a sensor"].Sensor = &core.SensorEvidence{SensorID: "s1"}
	claims["a record from elsewhere"].Source = "external"
	for what, claim := range claims {
		if got := controllerAlerts(t, claim, daily[0]); fmt.Sprint(got) != told {
			t.Errorf("%s makes it a controller: %q", what, got)
		}
	}
}

func TestControllerAlertsNameTheAccountInTheirFields(t *testing.T) {
	for what, test := range map[string]struct {
		event *core.SecurityEvent
		key   string
	}{
		"a copy": {directoryCopy("anna", "10.0.0.7"), "actor"}, "an account without proof": {firstTicket("anna", "10.0.0.7", "0", "0x17"), "account"},
	} {
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		if err := g.HandleEvent(test.event); err != nil {
			t.Fatal(err)
		}
		g.Stop()
		cp.mu.Lock()
		if len(cp.alerts) != 1 || cp.alerts[0].Metadata[test.key] != "anna" {
			t.Errorf("%s: %+v", what, cp.alerts)
		}
		cp.mu.Unlock()
	}
}

func TestKerberoastingFromControllerRecords(t *testing.T) {
	var attack, old, modern []*core.SecurityEvent
	for i := range 8 {
		attack = append(attack, serviceTicket("ann@SHOP.LOCAL", "10.0.0.7", fmt.Sprintf("svc-%d", i), "0x17"))
		old = append(old, serviceTicket("ann@SHOP.LOCAL", "10.0.0.7", "svc-old", "0x17"))
		modern = append(modern, serviceTicket("ann@SHOP.LOCAL", "10.0.0.7", fmt.Sprintf("svc-%d", i), "0x12"))
	}
	if got := controllerAlerts(t, attack...); fmt.Sprint(got) != "[CRITICAL Kerberoasting Attack Detected]" {
		t.Errorf("attack: %q", got)
	}
	for name, events := range map[string][]*core.SecurityEvent{"one old program": old, "AES tickets": modern} {
		if got := controllerAlerts(t, events...); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestASREPRoasting(t *testing.T) {
	var attack []*core.SecurityEvent
	for i := range 6 {
		attack = append(attack, firstTicket(fmt.Sprintf("user%d", i), "10.0.0.7", "0", "0x17"))
	}
	if got := controllerAlerts(t, attack...); fmt.Sprint(got) != "[MEDIUM Password Hash Given Without A Password HIGH AS-REP Roasting Detected]" {
		t.Errorf("attack: %q", got)
	}
	aes := []*core.SecurityEvent{}
	for i := range 6 {
		aes = append(aes, firstTicket(fmt.Sprintf("user%d", i), "10.0.0.7", "0", "0x12"))
	}
	if got := controllerAlerts(t, aes...); len(got) == 0 || !strings.HasPrefix(got[len(got)-1], "HIGH") {
		t.Errorf("attack that asks for AES: %q", got)
	}
	// One old system whose account needs no proof signs in all day.
	var legacy []*core.SecurityEvent
	for range 50 {
		legacy = append(legacy, firstTicket("sapservice", "10.0.0.30", "0", "0x17"))
	}
	if got := controllerAlerts(t, legacy...); fmt.Sprint(got) != "[MEDIUM Password Hash Given Without A Password]" {
		t.Errorf("legacy account: %q", got)
	}
	var ordinary []*core.SecurityEvent
	for i := range 40 {
		ordinary = append(ordinary, firstTicket(fmt.Sprintf("user%d", i), "10.0.0.40", "2", "0x12"), firstTicket(fmt.Sprintf("card%d", i), "10.0.0.40", "15", "0x12"),
			firstTicket(fmt.Sprintf("old%d", i), "10.0.0.40", "2", "0x17"), firstTicket(fmt.Sprintf("PC%d$", i), "10.0.0.41", "0", "0x12"))
	}
	if got := controllerAlerts(t, ordinary...); len(got) != 0 {
		t.Errorf("ordinary sign-ins: %q", got)
	}
}
