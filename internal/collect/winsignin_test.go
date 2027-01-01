package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func signInRecord(id int, user, ip, kind string) string {
	return fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>%d</EventID><Version>0</Version><Level>0</Level><TimeCreated SystemTime='2026-12-25T01:02:03.4567890Z'/><EventRecordID>4711</EventRecordID><Channel>Security</Channel><Computer>SHOP-PC</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-0-0</Data><Data Name='TargetUserName'>%s</Data><Data Name='TargetDomainName'>SHOP-PC</Data><Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>%s</Data><Data Name='WorkstationName'>-</Data><Data Name='IpAddress'>%s</Data><Data Name='IpPort'>50123</Data></EventData></Event>`, id, user, kind, ip)
}

func TestWindowsSignIns(t *testing.T) {
	c := NewWindowsSignInCollector("", "")
	e := c.parse(signInRecord(4625, "Administrator", "203.0.113.9", "3"))
	if e == nil || e.Type != "auth_failure" || e.SourceIP != "203.0.113.9" || e.Details["username"] != "Administrator" ||
		e.Details["reason"] != "0xc000006a" || e.Details["workstation"] != nil || e.Timestamp.Second() != 3 || len(core.ValidateEvent(e)) != 0 {
		t.Fatalf("%+v", e)
	}
	if e := c.parse(signInRecord(4624, "ann", "::ffff:203.0.113.9", "10")); e == nil || e.Type != "auth_success" || e.SourceIP != "203.0.113.9" {
		t.Fatalf("%+v", e)
	}
	for sid, want := range map[string]any{"S-1-5-21-1-2-3-1104": "S-1-5-21-1-2-3-1104", "S-1-0-0": nil, "S-1-5-7": nil} {
		record := strings.Replace(signInRecord(4624, "ANN", "203.0.113.9", "3"), "<EventData>", "<EventData><Data Name='TargetUserSid'>"+sid+"</Data>", 1)
		if e := c.parse(record); e == nil || e.Details["user_sid"] != want {
			t.Errorf("%s: %+v", sid, e)
		}
	}
	if e := c.parse(signInRecord(4625, "ann", "-", "2")); e == nil || e.SourceIP != "" {
		t.Fatalf("a mistyped password at the keyboard has no address: %+v", e)
	}
	for name, record := range map[string]string{
		"service":       signInRecord(4624, "SYSTEM", "-", "5"),
		"computer":      signInRecord(4624, "PC7$", "10.0.0.7", "3"),
		"anonymous":     signInRecord(4624, "ANONYMOUS LOGON", "10.0.0.7", "3"),
		"this computer": signInRecord(4624, "ann", "127.0.0.1", "3"),
		"other event":   signInRecord(4672, "ann", "10.0.0.7", "3"),
		"broken":        "<Event><System>",
		"empty":         "",
	} {
		if e := c.parse(record); e != nil {
			t.Errorf("%s: %+v", name, e)
		}
	}
	// The name is typed by the attacker. It cannot change the address.
	e = c.parse(signInRecord(4625, "x&lt;/Data>&lt;Data Name='IpAddress'>198.51.100.1", "203.0.113.9", "3"))
	if e == nil || e.SourceIP != "203.0.113.9" || !strings.Contains(fmt.Sprint(e.Details["username"]), "198.51.100.1") {
		t.Fatalf("%+v", e)
	}
}
