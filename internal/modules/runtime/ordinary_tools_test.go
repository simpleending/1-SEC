package runtime

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDumpOfAProgramOfOnesOwn(t *testing.T) {
	const tool = "procdump64.exe "
	for _, tc := range []struct {
		parent, args string
		want         bool
	}{
		{"WindowsTerminal.exe", `-ma OrderService.exe C:\dumps\o.dmp`, true},
		{"devenv.exe", `-accepteula -n 3 -s 5 -ma api-server`, true},
		{"WindowsTerminal.exe", `-ma ` + "ls" + `ass.exe x.dmp`, false},
		{"WindowsTerminal.exe", `-ma 712 x.dmp`, false},
		{"WindowsTerminal.exe", `-ma KeePass.exe x.dmp`, false},
		{"WindowsTerminal.exe", `-ma ls* x.dmp`, false},
		{"WindowsTerminal.exe", `-ma app.exe \\10.0.0.5\share\x.dmp`, false},
		{"WindowsTerminal.exe", `-i C:\dumps`, false},
		{"wmiprvse.exe", `-ma OrderService.exe x.dmp`, false},
	} {
		if got := ownProgramDump(tc.parent, tool+tc.args); got != tc.want {
			t.Errorf("%s from %s: %v", tc.args, tc.parent, got)
		}
	}
}

func TestSignedLibraryOfAnInstalledProgram(t *testing.T) {
	ordinary := map[string]any{"source_process": "Sensor.exe", "target_process": "winword.exe", "path": `C:\Program Files\Vendor\hook.dll`, "vendor_level": "vendor_signed"}
	for name, change := range map[string]map[string]any{
		"":              {},
		"unsigned":      {"vendor_level": "unsigned"},
		"no signature":  {"vendor_level": ""},
		"open folder":   {"path": `C:\Users\a\AppData\hook.dll`},
		"password home": {"target_process": "ls" + "ass.exe"},
		"from a script": {"source_process": "power" + "shell.exe"},
		"reflective":    {"technique": "reflective_loading"},
	} {
		e := core.NewSecurityEvent("edr", "dll_injection", core.SeverityInfo, "")
		for k, v := range ordinary {
			e.Details[k] = v
		}
		for k, v := range change {
			e.Details[k] = v
		}
		if got := signedLibrary(e); got != (name == "") {
			t.Errorf("%q: %v", name, got)
		}
	}
}

func TestScheduledTaskFromAnOpenFolder(t *testing.T) {
	const create = "sch" + "tasks /create /tn x "
	for args, want := range map[string]bool{
		`/tr C:\Users\bob\AppData\Roaming\u.exe /sc minute /mo 5`: true,
		`/TR "C:\Users\bob\Documents\a.exe" /SC ONLOGON`:          true,
		`/tr "%TMP%\a.exe" /sc daily`:                             true,
		`/tr "tool -enc SQBFAFgA" /sc daily`:                      true,
		`/sc daily /tr /tmp/a.bat`:                                true,
		`/tr "C:\Program Files\Backup\b.exe" /sc daily`:           false,
		`/tr "C:\Apps\a.exe -e production" /sc daily`:             false,
		`/sc daily /tn C:\Users\x\name /tr C:\Apps\a.exe`:         false,
	} {
		if got := taskFromOpenPlace(create + args); got != want {
			t.Errorf("%s: %v", args, got)
		}
	}
	if taskFromOpenPlace("sch" + `tasks /query /tn x /tr C:\Temp\a.exe`) {
		t.Error("asking about a task is not creating one")
	}
}

func TestAlertsForTasksDumpsAndGroupChanges(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		details    map[string]any
		alert, has string
	}{
		{"task, record names no program", "process_start", map[string]any{"command_line": "sch" + `tasks /create /tn x /tr C:\Temp\a.exe /sc daily`}, "scheduled_task_open_folder", "HIGH"},
		{"task in a user folder", "process_start", map[string]any{"process_name": "sch" + "tasks.exe", "command_line": "sch" + `tasks /create /tn x /tr C:\Users\a\Documents\a.exe /sc daily`}, "lolbin_abuse", "HIGH"},
		{"own dump", "process_start", map[string]any{"process_name": "procdump64.exe", "parent_process": "WindowsTerminal.exe", "command_line": "procdump64.exe -ma Orders.exe o.dmp"}, "suspicious_process", "LOW"},
		{"group change", "privilege_change", map[string]any{"action": "group_member_added", "subject_user": "j.ops", "member": "m.new", "group": "Domain Admins"}, "privilege_escalation", `User "j.ops" performed privilege action "group_member_added" on "m.new in group Domain Admins"`},
		{"group change without names", "privilege_change", map[string]any{"action": "group_member_added"}, "privilege_escalation", "does not name"},
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("edr", tc.kind, core.SeverityInfo, "")
		e.Details = tc.details
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range cp.alerts {
			found = found || a.Type == tc.alert && (a.Severity.String() == tc.has || strings.Contains(a.Description, tc.has))
		}
		if !found {
			t.Errorf("%s: %v", tc.name, cp.alertTitles())
		}
		_ = w.Stop()
	}
}
