package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The records of Windows go to all modules. One cause must give one alert, and
// daily work must give none above Low. An attack that grows may be told once
// more with a higher severity.
func TestWindowsAccountRecordsGiveOneAlert(t *testing.T) {
	by := []string{"SubjectUserName", "boss", "SubjectUserSid", "S-1-5-21-1-2-3-500", "SubjectLogonId", "0x77"}
	type record struct {
		id     int
		fields []string
	}
	rec := func(id int, fields ...string) record { return record{id, fields} }
	done := func(id int, fields ...string) record {
		return record{id, append(fields[:len(fields):len(fields)], by...)}
	}
	times := func(n int, make func(i int) record) (all []record) {
		for i := range n {
			all = append(all, make(i))
		}
		return all
	}
	signIn := func(from, kind string, more ...string) record {
		return rec(4624, append([]string{"TargetLogonId", "0x77", "IpAddress", from, "LogonType", kind, "TargetUserName", "boss", "TargetUserSid", "S-1-5-21-1-2-3-500"}, more...)...)
	}
	member := func(id int, group, groupSID, who, sid string) record {
		return done(id, "TargetUserName", group, "TargetSid", groupSID, "MemberName", "CN="+who+",OU=x,DC=a", "MemberSid", sid)
	}
	const admins, domainAdmins, anna = "S-1-5-32-544", "S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-1104"
	roast := func(user string) record {
		return rec(4768, "TargetUserName", user, "ServiceName", "krbtgt", "PreAuthType", "0", "Status", "0x0", "IpAddress", "10.0.0.66", "TicketEncryptionType", "0x17")
	}
	ticket := func(service, kind string) record {
		return rec(4769, "TargetUserName", "anna@A", "ServiceName", service, "TicketEncryptionType", kind, "IpAddress", "10.0.0.5", "Status", "0x0")
	}
	wrong := func(user string) record {
		return rec(4771, "TargetUserName", user, "Status", "0x18", "IpAddress", "10.0.0.66")
	}
	for name, story := range map[string]struct {
		want    string // every alert above Info, with its module
		records []record
	}{
		"administrator of this computer": {"HIGH identity_monitor privilege_escalation", []record{member(4732, "Administrators", admins, "anna", anna)}},
		"administrator of the domain":    {"HIGH identity_monitor privilege_escalation", []record{member(4728, "Domain Admins", domainAdmins, "anna", anna)}},
		"new account, then administrator": {"HIGH identity_monitor privilege_escalation", []record{done(4720, "TargetUserName", "eve", "TargetSid", anna), done(4724, "TargetUserName", "eve", "TargetSid", anna), done(4722, "TargetUserName", "eve", "TargetSid", anna),
			done(4738, "TargetUserName", "eve", "OldUacValue", "0x15", "NewUacValue", "0x10"), member(4732, "Administrators", admins, "eve", anna)}},
		"weakened account":              {"MEDIUM runtime_watcher account_weakened", []record{done(4738, "TargetUserName", "svc", "OldUacValue", "0x10", "NewUacValue", "0x10010")}},
		"guest account on":              {"MEDIUM runtime_watcher account_weakened", []record{done(4722, "TargetUserName", "Guest", "TargetSid", "S-1-5-21-1-2-3-501")}},
		"one hash asked":                {"MEDIUM network_guardian asrep_roasting", []record{roast("weak")}},
		"many hashes":                   {"MEDIUM network_guardian asrep_roasting, HIGH network_guardian asrep_roasting", times(6, func(i int) record { return roast(fmt.Sprint("weak", i)) })},
		"service tickets":               {"CRITICAL network_guardian kerberoasting", times(12, func(i int) record { return ticket(fmt.Sprint("svc", i), "0x17") })},
		"one password for many people":  {"HIGH auth_fortress brute_force, CRITICAL auth_fortress password_spray", times(40, func(i int) record { return wrong(fmt.Sprint("user", i)) })},
		"many passwords for one person": {"HIGH auth_fortress brute_force", times(40, func(int) record { return wrong("anna") })},
		"directory copied":              {"CRITICAL network_guardian dcsync", []record{signIn("10.0.0.66", "3"), done(4662, "Properties", "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")}},
		"old NTLM":                      {"LOW auth_fortress ntlmv1_sign_in", []record{signIn("10.0.0.66", "3", "AuthenticationPackageName", "NTLM", "LmPackageName", "NTLM V1")}},

		"a new colleague": {"", []record{signIn("10.0.0.5", "3"), done(4720, "TargetUserName", "ben", "TargetSid", anna), done(4724, "TargetUserName", "ben", "TargetSid", anna),
			done(4722, "TargetUserName", "ben", "TargetSid", anna), done(4738, "TargetUserName", "ben", "OldUacValue", "0x15", "NewUacValue", "0x10"), member(4728, "Sales", "S-1-5-21-1-2-3-1200", "ben", anna)}},
		"the help desk sets a password": {"LOW identity_monitor account_mutation", []record{signIn("10.0.0.5", "3"), done(4724, "TargetUserName", "anna", "TargetSid", anna)}},
		"locked and unlocked":           {"", []record{rec(4740, "TargetUserName", "anna", "TargetDomainName", "PC7"), done(4767, "TargetUserName", "anna", "TargetSid", anna)}},
		"an old account is closed":      {"", []record{done(4725, "TargetUserName", "ben", "TargetSid", anna), done(4726, "TargetUserName", "ben", "TargetSid", anna)}},
		"tickets of a day":              {"", times(12, func(i int) record { return ticket(fmt.Sprint("svc", i), "0x12") })},
		"a typing mistake":              {"", []record{wrong("anna"), wrong("anna"), signIn("10.0.0.66", "3", "AuthenticationPackageName", "Kerberos", "LmPackageName", "-")}},
		"new NTLM":                      {"", []record{signIn("10.0.0.5", "3", "AuthenticationPackageName", "NTLM", "LmPackageName", "NTLM V2")}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newReader(t, "signins", "accounts", "kerberos", "directory")
			var events []*core.SecurityEvent
			for _, one := range story.records {
				events = append(events, r.security(one.id, one.fields...)...)
			}
			var got []string
			for _, a := range alertsOf(t, events) {
				got = append(got, fmt.Sprint(a.Severity, " ", a.Module, " ", a.Type))
			}
			if all := strings.Join(got, ", "); all != story.want {
				t.Errorf("got %q, want %q", all, story.want)
			}
		})
	}
}
