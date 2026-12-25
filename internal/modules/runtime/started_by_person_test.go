package runtime

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func feedRuntime(w *Watcher, cp *capturingPipeline, kind string, d map[string]any) core.Severity {
	cp.mu.Lock()
	before := len(cp.alerts)
	cp.mu.Unlock()
	e := core.NewSecurityEvent("sensor", kind, core.SeverityInfo, "")
	e.Details = d
	_ = w.HandleEvent(e)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	loudest := core.Severity(-1)
	for _, a := range cp.alerts[before:] {
		loudest = max(loudest, a.Severity)
	}
	return loudest
}

func TestFakePasswordWindowsAndKeychain(t *testing.T) {
	for _, line := range []string{
		`osascript [password prompt, hidden input]`,
		`osascript -l JavaScript -e "ask('Enter your password', {hiddenAnswer: true})"`,
		`zenity --password --title=Update`,
		`security find-generic-password -w -s "Chrome Safe Storage"`,
		`security dump-keychain -d login.keychain-db`,
		`powershell -c "$c=$host.ui.PromptForCredential('Windows','Sign in','',''); $c.GetNetworkCredential().Password | Out-File p.txt"`,
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		got := feedRuntime(w, cp, "process_start", map[string]any{"process_name": "sh", "command_line": line})
		if got < core.SeverityMedium {
			t.Errorf("%s: %v", line, got)
		}
		_ = w.Stop()
	}
	for _, line := range []string{
		`osascript -e 'display notification "Your password expires soon"'`,
		`security find-generic-password -s build-token`,
		`zenity --entry --text="Project name"`,
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		if got := feedRuntime(w, cp, "process_start", map[string]any{"process_name": "sh", "command_line": line}); got >= core.SeverityMedium {
			t.Errorf("ordinary %s: %v", line, got)
		}
		_ = w.Stop()
	}
}

func TestInstalledProgramStartsItself(t *testing.T) {
	setup := func(parent, path string) map[string]any {
		return map[string]any{"hostname": "pc-7", "user": `CORP\a.ruiz`, "process_name": "NotesApp-Setup-x64.exe", "parent_process": parent, "path": path}
	}
	entry := func(command, key string) map[string]any {
		return map[string]any{"hostname": "pc-7", "user": `CORP\a.ruiz`, "process_name": "NotesApp-Setup-x64.exe", "name": "NotesApp", "command": command, "path": key}
	}
	const downloads = `C:\Users\a.ruiz\Downloads\NotesApp-Setup-x64.exe`
	const own = `"C:\Users\a.ruiz\AppData\Local\Programs\NotesApp\NotesApp.exe" --tray`
	const hkcu = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	for _, c := range []struct {
		name                 string
		parent, from, to, at string
		want                 core.Severity
	}{
		{"installer", "explorer.exe", downloads, own, hkcu, core.SeverityLow},
		{"not started by a person", "winword.exe", downloads, own, hkcu, core.SeverityMedium},
		{"opened from a temporary folder", "explorer.exe", `C:\Users\a.ruiz\AppData\Local\Temp\7z1\NotesApp-Setup-x64.exe`, own, hkcu, core.SeverityMedium},
		{"another program", "explorer.exe", downloads, `C:\Users\a.ruiz\AppData\Local\Xq\xq.exe`, hkcu, core.SeverityMedium},
		{"roaming folder", "explorer.exe", downloads, `C:\Users\a.ruiz\AppData\Roaming\NotesApp\NotesApp.exe`, hkcu, core.SeverityMedium},
		{"for every user", "explorer.exe", downloads, own, `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, core.SeverityMedium},
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		feedRuntime(w, cp, "process_start", setup(c.parent, c.from))
		if got := feedRuntime(w, cp, "registry_run_key", entry(c.to, c.at)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
		_ = w.Stop()
	}
}

func TestServicingChangesItsOwnTask(t *testing.T) {
	task := func(name, process, parent, change, command string) core.Severity {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		defer w.Stop()
		return feedRuntime(w, cp, "scheduled_task", map[string]any{"name": name, "process_name": process, "parent_process": parent, "change_type": change, "command": command, "user": "SYSTEM"})
	}
	const own = `\Microsoft\Windows\Servicing\StartComponentCleanup`
	if got := task(own, "TiWorker.exe", "svchost.exe", "updated", ""); got != core.SeverityLow {
		t.Errorf("servicing: %v", got)
	}
	for name, got := range map[string]core.Severity{
		"new task":          task(own, "TiWorker.exe", "svchost.exe", "created", ""),
		"other folder":      task(`\Updater`, "TiWorker.exe", "svchost.exe", "modified", ""),
		"other parent":      task(own, "TiWorker.exe", "cmd.exe", "modified", ""),
		"other program":     task(own, "schtasks.exe", "svchost.exe", "modified", ""),
		"fake in temp":      task(own, `C:\Users\x\AppData\Local\Temp\TiWorker.exe`, "services.exe", "modified", ""),
		"starts user files": task(own, "TiWorker.exe", "services.exe", "modified", `C:\ProgramData\a.exe`),
	} {
		if got < core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestHiddenStartIsOnlySuspiciousForScripts(t *testing.T) {
	for command, loud := range map[string]bool{
		`"C:\Program Files\CloudBox\cloudbox.exe" --hidden`:                           false,
		`C:\Users\ola\AppData\Local\Chatter\chatter.exe --start-hidden --bypass-tray`: false,
		`powershell.exe -WindowStyle Hidden -File C:\Users\ola\x.ps1`:                 true,
		`powershell -ep bypass -f c:\users\public\a.ps1`:                              true,
		`C:\Users\Public\p.exe -w hidden -c go`:                                       true,
	} {
		cp := makeCapturingPipeline()
		w := startedModuleWithPipeline(t, cp)
		got := feedRuntime(w, cp, "registry_run_key", map[string]any{"name": "App", "command": command, "user": "ola"})
		if (got == core.SeverityCritical) != loud {
			t.Errorf("%s: %v", command, got)
		}
		_ = w.Stop()
	}
}
