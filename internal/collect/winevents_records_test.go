package collect

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	auditing     = "Microsoft-Windows-Security-Auditing"
	eventlogName = "Microsoft-Windows-Eventlog"
	psName       = "Microsoft-Windows-PowerShell"
	defenderName = "Microsoft-Windows-Windows Defender"
)

// reader turns records into events as the collector does, without a log.
type reader struct {
	t      *testing.T
	p      *windowsParser
	now    time.Time
	status WindowsLogStatus
}

func newReader(t *testing.T, groups ...string) *reader {
	r := &reader{t: t, p: newWindowsParser("windows", groups), now: time.Now()}
	r.p.address = func() string { return "10.0.0.9" }
	r.p.readTask = func(string) (string, error) { return "", errors.New("no such task") }
	r.p.nameOf = func(string) string { return "" }
	return r
}

func (r *reader) text(text string) []*core.SecurityEvent {
	r.t.Helper()
	record := decodeWindowsRecord(text)
	if record == nil {
		r.t.Fatalf("not readable: %s", text)
	}
	return r.p.parse(record, r.now, &r.status, func(change func()) { change() })
}

func (r *reader) read(log, provider string, id int, fields ...string) []*core.SecurityEvent {
	r.t.Helper()
	return r.text(windowsXML(log, provider, id, 7, r.now, fields...))
}

func (r *reader) security(id int, fields ...string) []*core.SecurityEvent {
	r.t.Helper()
	return r.read(securityLog, auditing, id, fields...)
}

func (r *reader) flush(after time.Duration) []*core.SecurityEvent {
	return r.p.flush(r.now.Add(after), false, func(change func()) { change() })
}

// one checks that there is one event of this type with these details.
func one(t *testing.T, events []*core.SecurityEvent, kind string, details ...string) *core.SecurityEvent {
	t.Helper()
	if len(events) != 1 || events[0].Type != kind {
		t.Fatalf("got %d events %+v, want one %s", len(events), events, kind)
	}
	for i := 0; i < len(details); i += 2 {
		if got, _ := events[0].Details[details[i]].(string); got != details[i+1] {
			t.Errorf("%s: %s is %q, not %q", kind, details[i], got, details[i+1])
		}
	}
	if !events[0].ObservationOnly || events[0].Details["reported_by"] == nil {
		t.Errorf("%s could start a response on this computer: %+v", kind, events[0])
	}
	return events[0]
}

func none(t *testing.T, what string, events []*core.SecurityEvent) {
	t.Helper()
	if len(events) != 0 {
		t.Errorf("%s gives %s %+v", what, events[0].Type, events[0].Details)
	}
}

func TestProcessStartRecord(t *testing.T) {
	r := newReader(t, "processes")
	one(t, r.security(4688, "SubjectUserName", "anna", "NewProcessId", "0x1a4", "NewProcessName", `C:\Windows\System32\whoami.exe`, "ProcessId", "0x10",
		"CommandLine", "whoami /all", "TargetUserName", "-", "ParentProcessName", `C:\Windows\explorer.exe`),
		"process_start", "process_name", "whoami.exe", "pid", "420", "parent_process_id", "16", "command_line", "whoami /all", "user", "anna", "parent_process", "explorer.exe")
}

func TestServiceRecords(t *testing.T) {
	r := newReader(t, "services")
	both := []string{"ServiceName", "Backup", "ServiceType", "user mode service"}
	one(t, r.read(systemLog, "Service Control Manager", 7045, append(both, "ImagePath", `C:\A\b.exe`)...), "windows_service", "name", "Backup", "command", `C:\A\b.exe`)
	none(t, "the same service in the other log", r.security(4697, append(both, "ServiceFileName", `C:\A\b.exe`)...))
	if r.status.Repeated != 1 {
		t.Errorf("the repeated service is not counted: %+v", r.status)
	}
	one(t, r.read(systemLog, "Service Control Manager", 7045, append(both, "ImagePath", `C:\A\other.exe`)...), "windows_service", "command", `C:\A\other.exe`)
	one(t, r.read(systemLog, "Service Control Manager", 7045, "ServiceName", "drv", "ImagePath", `\??\C:\Temp\d.sys`, "ServiceType", "kernel mode driver"), "driver_load", "path", `C:\Temp\d.sys`)
	one(t, r.security(4697, "ServiceName", "drv2", "ServiceFileName", `\SystemRoot\System32\drivers\e.sys`, "ServiceType", "0x1"), "driver_load", "path", `C:\Windows\System32\drivers\e.sys`)
	none(t, "a record that only looks like one", r.read(systemLog, "Some Program", 7045, both...))
}

func taskXML(command, arguments string) string {
	return `<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Settings><Hidden>true</Hidden></Settings><Actions Context="Author"><Exec><Command>` +
		xmlText(command) + `</Command><Arguments>` + xmlText(arguments) + `</Arguments></Exec></Actions></Task>`
}

func TestTaskRecords(t *testing.T) {
	r := newReader(t, "tasks")
	one(t, r.security(4698, "SubjectUserName", "anna", "TaskName", `\Sync`, "TaskContent", taskXML(`C:\A\sync.exe`, "/q")),
		"scheduled_task", "name", `\Sync`, "command", `C:\A\sync.exe /q`, "user", "anna", "hidden", "true", "action", "created")
	r.p.readTask = func(name string) (string, error) { return taskXML(`C:\A\sync.exe`, "/q"), nil }
	none(t, "the same task in the other log", r.read(taskLog, "Microsoft-Windows-TaskScheduler", 106, "TaskName", `\Sync`, "UserContext", "PC1\\anna"))
	one(t, r.security(4702, "TaskName", `\Sync`, "TaskContentNew", taskXML(`C:\A\other.exe`, "")), "scheduled_task", "command", `C:\A\other.exe`, "action", "updated")
	r.p.readTask = func(string) (string, error) { return "", errors.New("gone already") }
	none(t, "a name whose command can still come", r.read(taskLog, "Microsoft-Windows-TaskScheduler", 106, "TaskName", `\Short`))
	one(t, r.flush(time.Minute), "scheduled_task", "command_unknown", "true")
}

func TestTaskFileNamesCannotLeaveTheFolder(t *testing.T) {
	t.Setenv("SystemRoot", t.TempDir())
	for _, name := range []string{``, `task`, `\..\..\x`, `\a:b`, `\a/b`, `\a%TEMP%`} {
		if _, err := readTaskFile(name); err == nil || !strings.Contains(err.Error(), "not the name") {
			t.Errorf("%q is accepted: %v", name, err)
		}
	}
}

func TestClearedLogsAndAuditPolicy(t *testing.T) {
	r := newReader(t, "logs")
	cleared := strings.Replace(windowsXML(securityLog, eventlogName, 1102, 1, r.now), "<EventData></EventData>",
		"<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>anna</SubjectUserName></LogFileCleared></UserData>", 1)
	one(t, r.text(cleared), "log_cleared", "log", "Security", "user", "anna", "saved_first", "")
	one(t, r.read(systemLog, eventlogName, 104, "Channel", "Application", "BackupPath", `C:\b.evtx`), "log_cleared", "log", "Application", "saved_first", "true")
	none(t, "another program with this number", r.read(systemLog, "Some Program", 104, "Channel", "Application"))

	part := "{0CCE922B-69AE-11D9-BED3-505054503030}"
	none(t, "a change that may not be over", r.security(4719, "SubjectUserName", "anna", "SubcategoryGuid", part, "AuditPolicyChanges", "%%8448, %%8450"))
	one(t, r.flush(time.Minute), "audit_policy_change", "removed", "process starts", "user", "anna")
	// Group policy takes a setting away and puts it back.
	r.security(4719, "SubjectUserName", "PC1$", "SubcategoryGuid", part, "AuditPolicyChanges", "%%8448")
	r.security(4719, "SubjectUserName", "PC1$", "SubcategoryGuid", part, "AuditPolicyChanges", "%%8449")
	none(t, "a refreshed policy", r.flush(time.Minute))
}

func TestAccountRecords(t *testing.T) {
	r := newReader(t, "accounts")
	none(t, "a sign-in that nobody asked for", r.security(4624, "TargetLogonId", "0x77", "IpAddress", "::ffff:10.0.0.5", "LogonType", "3", "TargetUserName", "boss"))
	by := []string{"SubjectUserName", "boss", "SubjectUserSid", "S-1-5-21-1-2-3-500", "SubjectLogonId", "0x77"}
	if e := one(t, r.security(4720, append(by, "TargetUserName", "new1")...), "user_created", "username", "new1", "created_by", "boss"); e.SourceIP != "10.0.0.5" {
		t.Errorf("the address of the session is %q", e.SourceIP)
	}
	none(t, "the first password of a new account", r.security(4724, append(by, "TargetUserName", "new1")...))
	one(t, r.security(4724, append(by, "TargetUserName", "old")...), "password_reset", "initiated_by", "boss")
	one(t, r.security(4732, append(by, "TargetUserName", "Administratoren", "TargetSid", "S-1-5-32-544", "MemberName", `CN=Smith\, Ann,OU=x,DC=a`, "MemberSid", "S-1-5-21-1-2-3-1104")...),
		"role_change", "new_role", "Administrators", "user_id", "Smith, Ann", "granted_by", "boss")
	one(t, r.security(4728, append(by, "TargetUserName", "Domain Admins", "TargetSid", "S-1-5-21-1-2-3-512", "MemberName", "-", "MemberSid", "S-1-5-21-1-2-3-1104")...), "role_change", "new_role", "Domain Admins")
	none(t, "joining a domain", r.security(4732, "SubjectUserSid", "S-1-5-18", "SubjectUserName", "PC1$", "TargetUserName", "Administrators", "TargetSid", "S-1-5-32-544", "MemberSid", "S-1-5-21-1-2-3-512"))
	one(t, r.security(4738, append(by, "TargetUserName", "svc", "OldUacValue", "0x10", "NewUacValue", "0x10010")...), "account_change", "weakened", "no Kerberos pre-authentication is needed")
	one(t, r.security(4738, append(by, "TargetUserName", "svc", "OldUacValue", "0x10", "NewUacValue", "0x210")...), "account_change", "weakened", "")
	one(t, r.security(4740, "TargetUserName", "anna", "TargetDomainName", "PC7"), "account_change", "action", "locked", "caller_computer", "PC7")
	if e := one(t, r.security(4722, "SubjectUserName", "boss", "SubjectLogonId", "0x99", "TargetUserName", "Gast", "TargetSid", "S-1-5-21-1-2-3-501"), "account_change", "weakened", "the guest account was switched on"); e.SourceIP != "" {
		t.Errorf("a session that began before the engine has the address %q", e.SourceIP)
	}
	none(t, "a sign-in at the screen", r.security(4624, "TargetLogonId", "0x88", "IpAddress", "127.0.0.1", "LogonType", "2", "TargetUserName", "boss"))
	if e := one(t, r.security(4725, "SubjectUserName", "boss", "SubjectLogonId", "0x88", "TargetUserName", "old"), "account_change", "action", "disabled"); e.SourceIP != "10.0.0.9" {
		t.Errorf("a session at the screen has the address %q", e.SourceIP)
	}
}

// Records about local accounts give only the number of a new member.
func TestGroupMembersHaveAName(t *testing.T) {
	r := newReader(t, "accounts")
	join := func(sid string) []*core.SecurityEvent {
		return r.security(4732, "TargetUserName", "Administrators", "TargetSid", "S-1-5-32-544", "MemberName", "-", "MemberSid", sid, "SubjectUserName", "boss")
	}
	r.security(4720, "TargetUserName", "helper", "TargetSid", "S-1-5-21-1-2-3-1005", "SubjectUserName", "boss")
	one(t, join("S-1-5-21-1-2-3-1005"), "role_change", "user_id", "helper", "member_sid", "S-1-5-21-1-2-3-1005")
	one(t, join("S-1-5-21-1-2-3-1006"), "role_change", "user_id", "S-1-5-21-1-2-3-1006")
	r.p.nameOf = func(string) string { return "anna" }
	one(t, join("S-1-5-21-1-2-3-1007"), "role_change", "user_id", "anna")
}

// A sign-in that is left out with other accounts is passed on for a decoy.
func TestWindowsRecordsOfADecoy(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Modules["auth_fortress"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"decoy_accounts": []any{"svc-legacy"}}}
	decoys, err := core.ReadDecoyAccounts(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		id     int
		fields []string
		kind   string
	}{
		"a sign-in at the controller": {4768, []string{"PreAuthType", "2", "Status", "0x0", "IpAddress", "::ffff:10.0.0.66"}, "auth_success"},
		"the account is turned off":   {4768, []string{"Status", "0x12", "IpAddress", "10.0.0.66"}, "auth_attempt"},
		"the password is too old":     {4771, []string{"Status", "0x17", "IpAddress", "10.0.0.66"}, "auth_attempt"},
		"a wrong password":            {4771, []string{"Status", "0x18", "IpAddress", "10.0.0.66"}, "auth_failure"},
		"a ticket for a computer":     {4769, []string{"ServiceName", "FILE1$", "Status", "0x0", "IpAddress", "10.0.0.66"}, "kerberos_event"},
		"the old protocol":            {4776, []string{"Workstation", "PC7", "Status", "0x0"}, "auth_success"},
		"the same, at a wrong hour":   {4776, []string{"Workstation", "PC7", "Status", "0xC000006F"}, "auth_attempt"},
		"at the screen":               {4624, []string{"LogonType", "2"}, "auth_success"},
	} {
		r := newReader(t, "kerberos", "signins")
		r.p.controller = true
		none(t, name+" of another account", r.security(c.id, append([]string{"TargetUserName", "FILE2$"}, c.fields...)...))
		r.p.signIns.decoys = decoys
		events := r.security(c.id, append([]string{"TargetUserName", "SVC-legacy", "TargetDomainName", "CORP"}, c.fields...)...)
		if len(events) != 1 || events[0].Type != c.kind || events[0].Details["username"] != "SVC-legacy" {
			t.Errorf("%s: %+v", name, events)
		}
	}
}

func TestDomainControllerRecords(t *testing.T) {
	r := newReader(t, "kerberos", "directory")
	one(t, r.security(4769, "TargetUserName", "anna@A", "ServiceName", "svc-sql", "TicketEncryptionType", "0x17", "IpAddress", "::ffff:10.0.0.5", "Status", "0x0"), "kerberos_event", "ticket_type", "TGS", "service_name", "svc-sql", "encryption_type", "0x17")
	one(t, r.security(4768, "TargetUserName", "weak", "ServiceName", "krbtgt", "PreAuthType", "0", "Status", "0x0", "IpAddress", "10.0.0.5"), "kerberos_event", "ticket_type", "TGT", "pre_auth_type", "0")
	one(t, r.security(4771, "TargetUserName", "anna", "Status", "0x18", "IpAddress", "::ffff:10.0.0.5"), "auth_failure", "username", "anna")
	one(t, r.security(4768, "TargetUserName", "nobody", "Status", "0x6", "IpAddress", "10.0.0.5"), "auth_failure", "reason", "unknown user")
	for what, fields := range map[string][]string{
		"an ordinary sign-in":     {"TargetUserName", "anna", "PreAuthType", "2", "Status", "0x0"},
		"a computer without auth": {"TargetUserName", "PC1$", "Status", "0x17"},
	} {
		none(t, what, r.security(4768, fields...))
	}
	none(t, "a ticket for a computer", r.security(4769, "TargetUserName", "anna", "ServiceName", "FILE1$", "Status", "0x0"))
	one(t, r.security(4776, "TargetUserName", "anna", "Workstation", `\\PC7`, "Status", "0xC000006A"), "auth_failure", "username", "anna", "workstation", "PC7", "reason", "wrong password")
	none(t, "a good password", r.security(4776, "TargetUserName", "anna", "Workstation", "PC7", "Status", "0x0"))
	none(t, "a computer", r.security(4776, "TargetUserName", "PC7$", "Workstation", "PC7", "Status", "0xc000006a"))
	none(t, "a wrong clock", r.security(4771, "TargetUserName", "anna", "Status", "0x25"))

	r.security(4624, "TargetLogonId", "0x55", "IpAddress", "10.0.0.66", "LogonType", "3", "TargetUserName", "mallory")
	e := one(t, r.security(4662, "SubjectUserName", "mallory", "SubjectLogonId", "0x55", "Properties", "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"), "credential_access", "username", "mallory")
	if e.SourceIP != "10.0.0.66" {
		t.Errorf("the address of the session is %q", e.SourceIP)
	}
	none(t, "reading the directory without secrets", r.security(4662, "SubjectUserName", "sp", "Properties", "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"))
}

func TestRemoteDesktopRecords(t *testing.T) {
	session := []string{"User", `A\anna`, "SessionID", "2", "Address", "203.0.113.7"}
	r := newReader(t, "remote_desktop")
	events := r.read(rdpLog, "x", 21, session...)
	if len(events) != 2 || events[0].Type != "auth_success" || events[1].Type != "rdp_connection" || events[1].SourceIP != "203.0.113.7" || events[1].DestIP != "10.0.0.9" {
		t.Fatalf("got %+v", events)
	}
	r = newReader(t, "remote_desktop", "signins")
	one(t, r.read(rdpLog, "x", 21, session...), "rdp_connection", "username", "anna")
	none(t, "the same session again", r.read(rdpLog, "x", 25, session...))
	none(t, "a session at the screen", r.read(rdpLog, "x", 21, "User", `A\anna`, "Address", "LOCAL"))
}

func TestShareRecords(t *testing.T) {
	r := newReader(t, "shares")
	file := func(share, name, mask string) []*core.SecurityEvent {
		return r.security(5145, "SubjectUserName", "anna", "IpAddress", "10.0.0.5", "ShareName", share, "RelativeTargetName", name, "AccessMask", mask)
	}
	one(t, file(`\\*\ADMIN$`, `tool.exe`, "0x2"), "share_write", "user", "anna")
	one(t, file(`\\*\Data`, `plan.docx`, "0x2"), "file_modified", "path", `\\*\Data\plan.docx`)
	none(t, "the same file again", file(`\\*\Data`, `plan.docx`, "0x2"))
	none(t, "reading", file(`\\*\Data`, `b.docx`, "0x1"))
	none(t, "a pipe", file(`\\*\IPC$`, `srvsvc`, "0x3"))
	for i := range sharesPerMinute + 10 {
		file(`\\*\Data`, strconv.Itoa(i), "0x2")
	}
	if r.status.Over == 0 {
		t.Error("files over the limit are not counted")
	}
}

func TestDefenderRecords(t *testing.T) {
	r := newReader(t, "defender")
	find := func(id int, detection string, more ...string) []*core.SecurityEvent {
		return r.read(defenderLog, defenderName, id, append(more, "Detection ID", detection, "Threat Name", "Test:A", "Severity ID", "5", "Severity Name", "Severe", "Path", `file:_C:\a\b.txt`)...)
	}
	none(t, "a find whose end follows", find(1116, "{1}"))
	if e := one(t, find(1117, "{1}", "Action ID", "2", "Action Name", "Quarantine", "Error Code", "0x00000000"), "external_finding", "rule", "Test:A", "path", `C:\a\b.txt`); e.Severity != core.SeverityMedium {
		t.Errorf("a removed find is %s", e.Severity)
	}
	find(1116, "{2}")
	if e := one(t, find(1118, "{2}", "Error Code", "0x80508023"), "external_finding"); e.Severity != core.SeverityHigh {
		t.Errorf("a find that stays is %s", e.Severity)
	}
	find(1116, "{3}")
	if e := one(t, r.flush(time.Minute), "external_finding"); e.Severity != core.SeverityHigh || e.Details["result"] == nil {
		t.Errorf("a find without an end is %+v", e)
	}
	none(t, "the end of a find that was told", find(1117, "{3}", "Action ID", "2", "Error Code", "0x0"))

	change := func(old, value string) []*core.SecurityEvent {
		return r.read(defenderLog, defenderName, 5007, "Old Value", old, "New Value", value)
	}
	const key = `HKLM\SOFTWARE\Microsoft\Windows Defender\`
	one(t, r.read(defenderLog, defenderName, 5001), "protection_change", "change", "real-time protection was switched off")
	one(t, change("", key+`Exclusions\Paths\C:\src = 0x0`), "protection_change", "setting", "paths", "value", `C:\src`)
	one(t, change("", key+`Real-Time Protection\DisableRealtimeMonitoring = 0x1`), "protection_change", "setting", "DisableRealtimeMonitoring")
	for what, values := range map[string][2]string{
		"an update": {key + `Signature Updates\x = 0x1`, key + `Signature Updates\x = 0x2`}, "a removed exclusion": {key + `Exclusions\Paths\C:\src = 0x0`, ""},
		"protection that is on": {"", key + `Real-Time Protection\DisableRealtimeMonitoring = 0x0`}, "a counter": {"", key + `Diagnostics\LastKnownGood = 0x3f1`},
	} {
		none(t, what, change(values[0], values[1]))
	}
}

func TestScriptRecords(t *testing.T) {
	r := newReader(t, "powershell")
	part := func(id string, n, of int, text string) []*core.SecurityEvent {
		return r.read(powershellLog, psName, 4104, "MessageNumber", strconv.Itoa(n), "MessageTotal", strconv.Itoa(of), "ScriptBlockText", text, "ScriptBlockId", id, "Path", "")
	}
	const wanted = `Add-MpPreference -ExclusionPath D:\src`
	none(t, "an ordinary script", part("a", 1, 1, "Get-Date"))
	one(t, part("b", 1, 1, wanted), "powershell_script", "script_rule", "protection_exclusion", "script_id", "b", "pid", "4321")
	none(t, "the same script again", part("b2", 1, 1, wanted))

	// A word can be cut in two, and the parts can come in any order.
	none(t, "the last part", part("c", 2, 2, `erence -ExclusionPath E:\x`))
	one(t, part("c", 1, 2, `Add-MpPref`), "powershell_script", "script_cut", "")
	none(t, "half a script", part("d", 1, 2, `Add-MpPreference -ExclusionPath F:\x`))
	one(t, r.flush(time.Minute), "powershell_script", "script_cut", "true")
	if r.status.Cut != 1 {
		t.Errorf("status %+v", r.status)
	}
	for i := range maxOpenScripts + 20 {
		part("open"+strconv.Itoa(i), 1, 3, "Get-Date")
	}
	if len(r.p.scripts) > maxOpenScripts {
		t.Errorf("%d scripts are kept", len(r.p.scripts))
	}
	// A long script is checked in pieces, so its end counts too.
	filler := strings.Repeat("# a line of ordinary text\n", 2000)
	found := 0
	for n := 1; n <= 12; n++ {
		text := filler
		if n == 12 {
			text += `Add-MpPreference -ExclusionPath G:\x`
		}
		found += len(part("long", n, 12, text))
	}
	if found != 1 {
		t.Errorf("the end of a long script gives %d events", found)
	}
}

func TestControlCharactersDoNotHideARecord(t *testing.T) {
	r := newReader(t, "powershell")
	text := windowsXML(powershellLog, psName, 4104, 7, r.now, "MessageNumber", "1", "MessageTotal", "1", "ScriptBlockText", "MARK\nAdd-MpPreference -ExclusionPath H:\\x", "ScriptBlockId", "z")
	for _, mark := range []string{"\x01", "&#x1;", "&#11;"} {
		r.p = newWindowsParser("windows", nil)
		one(t, r.text(strings.Replace(text, "MARK", mark, 1)), "powershell_script")
	}
}

func TestOldRecordsOnlyReport(t *testing.T) {
	r := newReader(t, "processes")
	events := r.text(windowsXML(securityLog, auditing, 4688, 3, r.now.Add(-time.Hour), "NewProcessName", `C:\a.exe`))
	if e := one(t, events, "process_start"); e.Details["logged_at"] == nil || time.Since(e.Timestamp) < 50*time.Minute {
		t.Errorf("an old record looks new: %+v", e)
	}
}

func sysmon(t *testing.T, id int, fields ...string) []*core.SecurityEvent {
	t.Helper()
	return newReader(t, "sysmon").read(sysmonLog, "Microsoft-Windows-Sysmon", id, fields...)
}

func TestMoreSysmonRecords(t *testing.T) {
	const windows, open = `C:\Windows\System32\svchost.exe`, `C:\Users\anna\AppData\Local\Temp\a.exe`
	set := func(key, value string) []*core.SecurityEvent {
		return sysmon(t, 13, "Image", `C:\Windows\regedit.exe`, "TargetObject", key, "Details", value)
	}
	one(t, sysmon(t, 1, "Image", windows, "CommandLine", "svchost -k a", "ProcessId", "5"), "process_start", "pid", "5", "reported_by", "sysmon")
	one(t, sysmon(t, 2, "Image", open, "TargetFilename", `C:\a\b.exe`), "sysmon_lead", "path", `C:\a\b.exe`)
	one(t, sysmon(t, 7, "Image", windows, "ImageLoaded", `C:\Users\anna\AppData\Local\Temp\x.dll`, "Signed", "false"), "sysmon_lead")
	one(t, sysmon(t, 9, "Image", open, "Device", `\Device\HarddiskVolume3`), "sysmon_lead")
	one(t, sysmon(t, 15, "Image", open, "TargetFilename", `C:\a\notes.txt:run.exe`), "sysmon_lead")
	one(t, sysmon(t, 16, "Configuration", `C:\c.xml`), "protection_change", "product", "Sysmon")
	one(t, sysmon(t, 17, "Image", open, "PipeName", `\PSEXESVC`), "sysmon_lead", "pipe", `\PSEXESVC`)
	one(t, sysmon(t, 27, "Image", open, "TargetFilename", `C:\a.exe`), "external_finding", "path", `C:\a.exe`)
	one(t, sysmon(t, 29, "Image", open, "TargetFilename", `C:\a.exe`), "file_created")
	for key, value := range map[string]string{
		`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger`: `C:\x.exe`,
		`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`:                                  `explorer.exe, C:\x.exe`,
		`HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential`:                `DWORD (0x00000001)`,
		`HKLM\System\CurrentControlSet\Control\Lsa\RunAsPPL`:                                                `DWORD (0x00000000)`,
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`:                          `DWORD (0x00000000)`,
		`HKU\S-1-5-21-1_Classes\ms-settings\shell\open\command\(Default)`:                                   `C:\x.exe`,
	} {
		if e := one(t, set(key, value), "registry_change", "path", key); e.Details["lead"] == nil {
			t.Errorf("%s has no reason", key)
		}
	}
	one(t, set(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\A`, `C:\a.exe`), "registry_run_key")
}

func TestOrdinarySysmonRecordsAreQuiet(t *testing.T) {
	const programs, windows = `C:\Program Files\A\a.exe`, `C:\Windows\System32\svchost.exe`
	for what, events := range map[string][]*core.SecurityEvent{
		"an installer sets a date":  sysmon(t, 2, "Image", `C:\Windows\System32\msiexec.exe`, "TargetFilename", `C:\Program Files\A\a.exe`),
		"Chrome sets a date":        sysmon(t, 2, "Image", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "TargetFilename", `C:\x.tmp`),
		"Sysmon starts":             sysmon(t, 4, "State", "Started"),
		"a signed library":          sysmon(t, 7, "Image", windows, "ImageLoaded", `C:\Users\anna\AppData\Local\Temp\x.dll`, "Signed", "true"),
		"a library of a program":    sysmon(t, 7, "Image", programs, "ImageLoaded", `C:\Program Files\A\b.dll`, "Signed", "false"),
		"a backup reads the disk":   sysmon(t, 9, "Image", programs, "Device", `\Device\HarddiskVolume3`),
		"a download":                sysmon(t, 15, "Image", programs, "TargetFilename", `C:\Users\anna\Downloads\setup.exe:Zone.Identifier`),
		"a pipe of Chrome":          sysmon(t, 17, "Image", programs, "PipeName", `\mojo.1234.5678.90`),
		"a pipe of Windows":         sysmon(t, 18, "Image", windows, "PipeName", `\wkssvc`),
		"the ordinary shell":        sysmon(t, 13, "Image", windows, "TargetObject", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, "Details", `explorer.exe`),
		"the ordinary userinit":     sysmon(t, 13, "Image", windows, "TargetObject", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit`, "Details", `C:\Windows\system32\userinit.exe,`),
		"no library for all":        sysmon(t, 13, "Image", windows, "TargetObject", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`, "Details", ``),
		"protection is switched on": sysmon(t, 13, "Image", windows, "TargetObject", `HKLM\System\CurrentControlSet\Control\Lsa\RunAsPPL`, "Details", `DWORD (0x00000001)`),
		"another value":             sysmon(t, 13, "Image", windows, "TargetObject", `HKLM\System\CurrentControlSet\Services\bam\State\x`, "Details", `Binary Data`),
	} {
		none(t, what, events)
	}
}

// secret stands for a password in these tests.
const secret = "Wint3rSun"

func hidesSecret(t *testing.T, what string, events []*core.SecurityEvent, keep string) {
	t.Helper()
	if len(events) != 1 {
		t.Fatalf("%s: %d events", what, len(events))
	}
	core.HoldCommandLines(events[0])
	if text := strings.ToLower(fmt.Sprint(events[0].Details)); strings.Contains(text, strings.ToLower(secret)) || !strings.Contains(text, keep) {
		t.Errorf("%s: %s", what, text)
	}
}

func TestSecretsDoNotLeaveTheReader(t *testing.T) {
	r := newReader(t, "defender", "powershell")
	hidesSecret(t, "a command that Defender found", r.read(defenderLog, defenderName, 1117, "Threat Name", "Test:A", "Detection ID", "{1}", "Action ID", "3", "Path", `CmdLine:_C:\tools\sync.exe --password `+secret+` --go`), "sync.exe")
	hidesSecret(t, "a command beside a file", r.read(defenderLog, defenderName, 1117, "Threat Name", "Test:A", "Detection ID", "{2}", "Action ID", "3", "Path", `file:_C:\a\b.txt; CmdLine:_C:\tools\sync.exe --password `+secret), "b.txt")
	hidesSecret(t, "a registry value", sysmon(t, 13, "Image", `C:\tools\setup.exe`, "TargetObject", `HKU\S-1-5-21-1\Environment\UserInitMprLogonScript`, "Details", `C:\tools\sync.exe --password `+secret), "sync.exe")
	script := func(text string) []*core.SecurityEvent {
		return r.read(powershellLog, psName, 4104, "MessageNumber", "1", "MessageTotal", "1", "ScriptBlockId", "a", "ScriptBlockText", text)
	}
	hidesSecret(t, "a script", script(`$p = ConvertTo-SecureString -String '`+secret+`' -AsPlainText -Force; New-Object KerberosRequestorSecurityToken`), "securitytoken")
}

func TestAServiceCannotPassAsADriver(t *testing.T) {
	r := newReader(t, "services")
	install := func(name, kind, command string) []*core.SecurityEvent {
		return r.read(systemLog, "Service Control Manager", 7045, "ServiceName", name, "ServiceType", kind, "ImagePath", command)
	}
	for i, test := range [][3]string{
		{"user mode service", `cmd.exe /c C:\Windows\Temp\a.bat x.sys`, "windows_service"},
		{"user mode service", `C:\Windows\Temp\a.sys`, "windows_service"},
		{"0x10", `C:\Windows\Temp\a.exe x.sys`, "windows_service"},
		{"Dienst im Benutzermodus", `cmd.exe /c C:\Windows\Temp\a.bat x.sys`, "windows_service"},
		{"", `C:\Windows\Temp\a x.sys`, "windows_service"},
		{"", `"C:\Windows\Temp\a.exe" "x.sys"`, "windows_service"},
		// Windows writes this word in its own language.
		{"Kernelmodustreiber", `\??\C:\Windows\Temp\a.sys`, "driver_load"},
		{"Kernelmodustreiber", `"C:\My Files\a.sys"`, "driver_load"},
		{"", `system32\drivers\a.sys`, "driver_load"},
		{"0x2", `\SystemRoot\System32\drivers\b.sys`, "driver_load"},
	} {
		if got := install(strconv.Itoa(i), test[0], test[1]); len(got) != 1 || got[0].Type != test[2] {
			t.Errorf("%q %q is %+v, not %s", test[0], test[1], got, test[2])
		}
	}
}

func TestTaskKeepsItsFolder(t *testing.T) {
	r := newReader(t, "tasks")
	in := strings.Replace(taskXML(`rundll32.exe`, `helper.dll,Start`), "</Arguments>", `</Arguments><WorkingDirectory>C:\Users\Public</WorkingDirectory>`, 1)
	one(t, r.security(4698, "TaskName", `\A`, "TaskContent", in), "scheduled_task", "working_directory", `C:\Users\Public`, "command", "rundll32.exe helper.dll,Start")
	none(t, "the same task", r.security(4702, "TaskName", `\A`, "TaskContentNew", in))
	one(t, r.security(4702, "TaskName", `\A`, "TaskContentNew", strings.Replace(in, `C:\Users\Public`, `C:\Windows\Temp`, 1)), "scheduled_task", "working_directory", `C:\Windows\Temp`)
}

func TestShortTaskIsToldOnce(t *testing.T) {
	made := func(r *reader) []*core.SecurityEvent {
		return r.security(4698, "TaskName", `\Short`, "TaskContent", taskXML(`C:\Windows\System32\cmd.exe`, "/c dir"))
	}
	named := func(r *reader) []*core.SecurityEvent {
		return r.read(taskLog, "Microsoft-Windows-TaskScheduler", 106, "TaskName", `\Short`)
	}
	r := newReader(t, "tasks")
	one(t, made(r), "scheduled_task", "command", `C:\Windows\System32\cmd.exe /c dir`)
	none(t, "the name alone, after the command", named(r))
	none(t, "nothing waits", r.flush(time.Minute))

	r = newReader(t, "tasks")
	none(t, "the name alone, which waits for the command", named(r))
	one(t, made(r), "scheduled_task", "command", `C:\Windows\System32\cmd.exe /c dir`)
	none(t, "the name after its command", r.flush(time.Minute))

	// A later task with this name is another one.
	r.now = r.now.Add(time.Hour)
	named(r)
	one(t, r.flush(time.Minute), "scheduled_task", "command_unknown", "true")
}

func TestBusySharesDoNotPushTasksOut(t *testing.T) {
	r := newReader(t, "tasks", "shares")
	task := func() []*core.SecurityEvent {
		return r.security(4702, "TaskName", `\Vendor`, "TaskContentNew", taskXML(`D:\App\up.exe`, ""))
	}
	one(t, task(), "scheduled_task")
	for i := range 9000 {
		if i%2900 == 0 {
			r.now = r.now.Add(61 * time.Second)
		}
		r.security(5145, "IpAddress", "10.0.0.5", "ShareName", `\\*\Data`, "RelativeTargetName", strconv.Itoa(i), "AccessMask", "0x2")
	}
	none(t, "a known task after many files", task())
}

// The words of a rule can stand in different parts, and a serious find can come
// after a lesser one.
func TestLongScriptsAreReadToTheEnd(t *testing.T) {
	r := newReader(t, "powershell")
	script := func(id string, parts ...string) (out []*core.SecurityEvent) {
		for i, text := range parts {
			out = append(out, r.read(powershellLog, psName, 4104, "MessageNumber", strconv.Itoa(i+1), "MessageTotal", strconv.Itoa(len(parts)), "ScriptBlockId", id, "ScriptBlockText", text)...)
		}
		return out
	}
	one(t, script("a", "$a = 1\n", "EnableScriptBlockLogging = 0"), "powershell_script", "script_rule", "logging_off")
	fill := strings.Repeat("# a comment\n", 5000)
	one(t, script("b", "KerberosRequestorSecurityToken\n"+fill, fill, fill, fill, fill, fill, fill, "$b = 1\nEnableScriptBlockLogging = 0"),
		"powershell_script", "script_rule", "logging_off", "other_rules", "service_ticket")
}

func TestSysmonStopsWithWindows(t *testing.T) {
	stop := func(r *reader) []*core.SecurityEvent {
		return r.read(sysmonLog, "Microsoft-Windows-Sysmon", 4, "State", "Stopped")
	}
	down := func(r *reader) []*core.SecurityEvent {
		return r.read(systemLog, "User32", 1074, "param1", "explorer.exe")
	}
	r := newReader(t, "sysmon")
	none(t, "a stop, which waits for the other log", stop(r))
	one(t, r.flush(time.Minute), "protection_change", "change", "Sysmon was stopped", "with_shutdown", "", "reported_by", "sysmon")
	stop(r)
	none(t, "the shutdown itself", down(r))
	one(t, r.flush(time.Minute), "protection_change", "with_shutdown", "true")
	r = newReader(t, "sysmon")
	down(r)
	r.now = r.now.Add(time.Hour)
	stop(r)
	one(t, r.flush(time.Minute), "protection_change", "with_shutdown", "")
	r = newReader(t, "sysmon")
	stop(r)
	r.read(systemLog, "Some Program", 1074)
	one(t, r.flush(time.Minute), "protection_change", "with_shutdown", "")
}

// Many programs write the number 0. Such a record is as good as any other.
func TestRecordWithoutANumberIsReadable(t *testing.T) {
	if r := decodeWindowsRecord(windowsXML("Application", "updater", 0, 7, time.Now())); r == nil || r.number != 7 {
		t.Errorf("got %+v", r)
	}
	if r := decodeWindowsRecord("<Event><System></System></Event>"); r != nil {
		t.Errorf("a record without anything is accepted: %+v", r)
	}
}
