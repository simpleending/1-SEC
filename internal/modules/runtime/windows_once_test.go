package runtime

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// alertOf gives the only alert of these events.
func alertOf(t *testing.T, what string, events ...*core.SecurityEvent) *core.Alert {
	t.Helper()
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer w.Stop()
	for _, e := range events {
		if err := w.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.alerts) != 1 {
		t.Fatalf("%s: %d alerts", what, len(cp.alerts))
	}
	return cp.alerts[0]
}

// The commands hold only the name of a program and an address. Real ones with
// their options are rightly taken for an attack by virus scanners.
func TestProgramsOfWindowsThatFetch(t *testing.T) {
	const none = core.Severity(-1)
	for _, test := range []struct {
		service       bool
		command, from string
		want          core.Severity
	}{
		{false, `C:\Windows\System32\msiexec.exe /i https://files.example.net/a.msi`, "", core.SeverityHigh},
		{true, `msiexec https://files.example.net/a.msi`, "", core.SeverityHigh},
		{false, `C:\Windows\System32\certutil.exe https://files.example.net/a`, "", core.SeverityHigh},
		{false, `"C:\Windows\System32\bitsadmin.exe" https://files.example.net/a`, "", core.SeverityHigh},
		{false, `C:\Windows\System32\curl.exe -o a.txt https://files.example.net/a`, "", core.SeverityMedium},
		// A name without a folder is looked for in the folder of the task.
		{false, `rundll32.exe helper.dll,Start`, `C:\Users\Public`, core.SeverityHigh},
		{false, `rundll32.exe .\helper.dll,Start`, `C:\Windows\Temp\`, core.SeverityHigh},
		{false, `powershell.exe -File run.ps1`, `"C:\Windows\Temp"`, core.SeverityHigh},
		{false, `wscript.exe "start.vbs"`, `%PUBLIC%`, core.SeverityHigh},
		{false, `updater.exe /q`, `\\files\share`, core.SeverityHigh},
		{false, `updater.exe /q`, `C:\Users\Public`, core.SeverityMedium},
		{false, `python.exe backup.py`, `C:\Users\anna\Documents`, core.SeverityMedium},
		// Ordinary.
		{false, `C:\Windows\System32\msiexec.exe /i C:\Windows\Installer\1a2b.msi /qn`, "", none},
		{true, `C:\Windows\System32\msiexec.exe /V`, "", none},
		{false, `C:\Windows\System32\certutil.exe -pulse`, "", none},
		{false, `C:\Windows\System32\curl.exe https://ping.example.net/backup`, "", core.SeverityLow},
		{true, `"C:\Program Files\Agent\agent.exe" --server https://agents.example.net`, "", none},
		{false, `"C:\Program Files\A\a.exe" --page https://www.example.net/news`, "", none},
		{false, `C:\Windows\System32\cmd.exe /c dir`, `C:\Users\Public`, core.SeverityLow},
		{false, `C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,Run`, `C:\Windows\Temp`, none},
		{false, `powershell.exe -File C:\Scripts\backup.ps1`, `C:\Scripts`, core.SeverityLow},
		{false, `powershell.exe -File backup.ps1`, `C:\Scripts`, core.SeverityLow},
		{false, `"C:\Program Files\A\a.exe" settings.xml`, `C:\Program Files\A`, none},
		{false, `C:\Windows\System32\defrag.exe -c`, `C:\Windows\System32`, none},
	} {
		got, why := gradeWindowsStart(`\Updater`, inFolder(test.command, test.from), test.service)
		if why == "" {
			got = none
		}
		if got != test.want {
			t.Errorf("%q in %q is %d (%s), want %d", test.command, test.from, got, why, test.want)
		}
	}
	a := alertOf(t, "a task with a folder", windowsEvent("scheduled_task", "name", `\A`, "action", "created", "command", `rundll32.exe helper.dll,Start`, "working_directory", `C:\Users\Public`))
	if a.Severity != core.SeverityHigh || !strings.Contains(a.Description, `C:\Users\Public`) {
		t.Errorf("%s %s", a.Severity, a.Description)
	}
}

func TestDriverFromAnOpenFolderIsToldOnce(t *testing.T) {
	driver := func(day int, path, hash string, more ...string) *core.SecurityEvent {
		e := windowsEvent("driver_load", append(more, "path", path, "driver_name", "tool.sys", "service_name", "tool", "hash", hash)...)
		e.Timestamp = e.Timestamp.Add(time.Duration(day) * 24 * time.Hour)
		return e
	}
	const path = `C:\Windows\Temp\tool.sys`
	const told = "MEDIUM driver_open_folder"
	var daily []*core.SecurityEvent
	for day := range 9 {
		daily = append(daily, driver(day, path, ""), driver(day, strings.ToUpper(path), "aa"))
	}
	expectAlerts(t, "every day", alertsFor(t, daily...), told)
	expectAlerts(t, "another file", alertsFor(t, append(daily, driver(9, path, "bb"), driver(10, path, "bb"), driver(11, path, "aa"))...), told, told)
	expectAlerts(t, "another path", alertsFor(t, driver(0, path, ""), driver(0, `C:\Windows\Temp\b\tool.sys`, "")), told, told)
	expectAlerts(t, "a bad signature later", alertsFor(t, driver(0, path, ""), driver(1, path, "", "signature", "Revoked")), told, "HIGH driver_open_folder")
	other := driver(0, path, "")
	other.Details["host_id"] = "PC2"
	expectAlerts(t, "another computer", alertsFor(t, driver(0, path, ""), other), told, told)
}

func TestSysmonAndLogsSwitchedOff(t *testing.T) {
	stopped := windowsEvent("protection_change", "change", "Sysmon was stopped", "product", "Sysmon")
	expectAlerts(t, "Sysmon stopped", alertsFor(t, stopped), "MEDIUM protection_disabled")
	stopped.Details["with_shutdown"] = "true"
	expectAlerts(t, "with Windows", alertsFor(t, stopped), "LOW protection_disabled")
	off := func() *core.SecurityEvent {
		const log = "Microsoft-Windows-Sysmon/Operational"
		return windowsEvent("protection_change", "change", "the log "+log+" was turned off", "product", "Windows", "log", log)
	}
	expectAlerts(t, "a log turned off, twice", alertsFor(t, off(), off()), "MEDIUM protection_disabled")
	erased := windowsEvent("log_cleared", "log", "MyApp")
	expectAlerts(t, "one erased log with two records", alertsFor(t, erased, erased), "LOW log_cleared")
}

// Names in the text of an alert also stand in its fields, so that they can be
// replaced before a cloud model sees them.
func TestNamesStandInTheFields(t *testing.T) {
	var locked []*core.SecurityEvent
	for i := range 5 {
		locked = append(locked, windowsEvent("account_change", "account", "user"+strconv.Itoa(i), "action", "locked", "caller_computer", "RECEPTION"))
	}
	type fields map[string]string
	for what, test := range map[string]struct {
		events []*core.SecurityEvent
		want   fields
	}{
		"locked accounts":  {locked, fields{"account": "user4", "caller_computer": "RECEPTION"}},
		"a weaker account": {[]*core.SecurityEvent{windowsEvent("account_change", "user", "boss", "account", "svc", "action", "changed", "weakened", "no password is needed")}, fields{"actor": "boss", "account": "svc"}},
		"an erased log":    {[]*core.SecurityEvent{windowsEvent("log_cleared", "log", "Security", "user", "boss")}, fields{"actor": "boss"}},
		"less auditing":    {[]*core.SecurityEvent{windowsEvent("audit_policy_change", "removed", "x", "user", "boss")}, fields{"actor": "boss"}},
		"a task":           {[]*core.SecurityEvent{windowsEvent("scheduled_task", "name", `\A`, "command", `C:\Users\Public\a.exe`, "user", `PC1\boss`)}, fields{"actor": `PC1\boss`}},
		"a service":        {[]*core.SecurityEvent{windowsEvent("windows_service", "name", "a", "command", `C:\Users\Public\a.exe`, "user", `.\svc`)}, fields{"account": `.\svc`, "actor": ""}},
		"an admin share":   {[]*core.SecurityEvent{windowsEvent("share_write", "path", `\\*\ADMIN$\a.exe`, "user", "boss")}, fields{"actor": "boss"}},
	} {
		alert := alertOf(t, what, test.events...)
		for key, want := range test.want {
			if got, _ := alert.Metadata[key].(string); got != want {
				t.Errorf("%s: %s is %q, not %q", what, key, got, want)
			}
		}
	}
}

// The watch of start entries and Sysmon see the same change.
func TestStartWatchAndSysmonTellOnce(t *testing.T) {
	const (
		winlogon = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
		options  = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\myapp.exe`
		run      = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
		lsa      = `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
		service  = `HKLM\SYSTEM\CurrentControlSet\Services\abc`
	)
	entry := func(kind, place, path, name, command string) startEntry {
		return startEntry{kind: kind, place: place, path: path, name: name, lines: []startLine{{command: command}}}
	}
	for what, test := range map[string]struct {
		sysmon *core.SecurityEvent
		watch  startEntry
		grade  core.Severity // as the watch judges it
	}{
		"the shell": {windowsEvent("registry_change", "path", winlogon+`\Shell`, "value", `explorer.exe, C:\x.exe`, "lead", "a program starts at every sign-in"),
			entry("startup_item", placeWinlogon, winlogon, "Shell", `explorer.exe, C:\x.exe`), core.SeverityHigh},
		"a debugger": {windowsEvent("registry_change", "path", options+`\Debugger`, "value", `C:\x.exe`, "lead", "another program starts in place of this one"),
			entry("startup_item", placeDebugger, options, "Debugger", `C:\x.exe`), core.SeverityMedium},
		"a sign-in library": {windowsEvent("registry_change", "path", strings.Replace(lsa, "SYSTEM", "System", 1)+`\Security Packages`, "value", "Binary Data", "lead", "a library loads into the sign-in service"),
			entry("startup_item", placeSignInLibrary, lsa, "Security Packages", "a b"), core.SeverityMedium},
		"the library of a service": {windowsEvent("registry_change", "path", service+`\Parameters\ServiceDll`, "value", `C:\x.dll`, "lead", "the library of a service"),
			entry("persistence_created", placeService, service, "", `C:\Windows\System32\svchost.exe -k a`), core.SeverityMedium},
		"a run key": {windowsEvent("registry_run_key", "path", run+`\Helper`, "name", "Helper", "command", `cmd /c C:\x.bat`),
			entry("registry_run_key", placeRunKey, run, "Helper", `cmd /c C:\x.bat`), core.SeverityHigh},
	} {
		for _, watchFirst := range []bool{false, true} {
			cp := makeCapturingPipeline()
			w := startedModuleWithPipeline(t, cp)
			look := func() {
				w.reportStart("PC1", test.grade, "found", "malicious_persistence", "found", startChange{startEntry: test.watch, isNew: true, added: test.watch.lines}, fileOrigin{})
			}
			if watchFirst {
				look()
			}
			if err := w.HandleEvent(test.sysmon); err != nil {
				t.Fatal(err)
			}
			if !watchFirst {
				look()
			}
			w.Stop()
			cp.mu.Lock()
			if len(cp.alerts) != 1 {
				t.Errorf("%s, watch first %t: %d alerts", what, watchFirst, len(cp.alerts))
			}
			cp.mu.Unlock()
		}
	}
}
