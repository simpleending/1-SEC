package runtime

import (
	"cmp"
	"regexp"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// Two kinds of start-up entries are ordinary daily work: a program that a
// person has just installed starts itself, and Windows servicing changes its
// own task. Both are only noted, and only when several facts agree.

const installMemory = 30 * time.Minute

type installerRun struct {
	at   time.Time
	name string // the program that the installer is for, letters and digits only
}

func newInstallerMemory() *lru.Cache[string, installerRun] {
	seen, _ := lru.New[string, installerRun](2048)
	return seen
}

var (
	setupName     = regexp.MustCompile(`(?i)^(.+?)[ _.-]*(client[ _.-]*)?(setup|installer|install)([ _.-]*(x64|x86|arm64|win(32|64)?|v?\d[\d.]*))*\.(exe|msi)$`)
	personsShell  = regexp.MustCompile(`(?i)(^|[\\/])explorer\.exe$`)
	systemsNames  = regexp.MustCompile(`^(microsoft|windows|system|service|svchost|update|updater|security|defender|google|chrome|driver|helper|client|app)`)
	ownFolderPath = regexp.MustCompile(`^"?(c:/users/[^/]+/appdata/local|%localappdata%)/(programs/)?([^/]+)/([^"]*/)?([^/"]+)\.exe("|\s|$)`)
)

func plainName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

func installKey(event *core.SecurityEvent, process string) string {
	machine := cmp.Or(getStringDetail(event, "hostname"), getStringDetail(event, "host_id"), event.SourceIP)
	return machine + "\x00" + strings.ToLower(getStringDetail(event, "user")) + "\x00" + strings.ToLower(baseName(process))
}

// noteInstaller remembers an installer that a person started from the desktop
// or the downloads folder.
func (w *Watcher) noteInstaller(event *core.SecurityEvent) {
	process := getStringDetail(event, "process_name")
	match := setupName.FindStringSubmatch(baseName(process))
	if match == nil || !personsShell.MatchString(getStringDetail(event, "parent_process")) || w.installers == nil {
		return
	}
	path := strings.ToLower(strings.ReplaceAll(cmp.Or(getStringDetail(event, "path"), getStringDetail(event, "executable_path")), `\`, "/"))
	// A file opened straight out of a mail or an archive lies in a temporary folder.
	if path != "" && (strings.Contains(path, "/temp/") || strings.Contains(path, "content.outlook") || strings.Contains(path, "..")) {
		return
	}
	name := plainName(match[1])
	if len(name) < 4 || systemsNames.MatchString(name) {
		return
	}
	w.installers.Add(installKey(event, process), installerRun{time.Now(), name})
}

// ownStartEntry is true when such an installer adds, for this user only, the
// program of its own name from that program's own folder.
func (w *Watcher) ownStartEntry(event *core.SecurityEvent, command string) bool {
	if event.Type != "registry_run_key" || w.installers == nil {
		return false
	}
	process := cmp.Or(getStringDetail(event, "process_name"), getStringDetail(event, "source_process"))
	run, ok := w.installers.Get(installKey(event, process))
	if !ok || time.Since(run.at) > installMemory {
		return false
	}
	key := strings.ToLower(getStringDetail(event, "path") + " " + getStringDetail(event, "key"))
	if strings.Contains(key, "hklm") || strings.Contains(key, "hkey_local_machine") {
		return false
	}
	level := strings.ToLower(getStringDetail(event, "vendor_level"))
	if strings.Contains(level, "unsigned") || level == "none" || level == "invalid" || level == "revoked" {
		return false
	}
	program := strings.ToLower(strings.ReplaceAll(command, `\`, "/"))
	match := ownFolderPath.FindStringSubmatch(program)
	if match == nil || strings.Contains(program, "..") || interpreter.MatchString(match[5]+".exe") {
		return false
	}
	folder, file := plainName(match[3]), plainName(match[5])
	return strings.HasPrefix(folder, run.name) && strings.HasPrefix(file, run.name)
}

var runsScripts = regexp.MustCompile(`\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|conhost)\b|-w\w*\s+hidden\b|-e\w*p\w*\s+bypass\b`)

var (
	servicingProgram = regexp.MustCompile(`(?i)(^|[\\/])(tiworker|trustedinstaller|usoclient|usoworker|mousocoreworker|wuauclt)\.exe$`)
	servicingParent  = regexp.MustCompile(`(?i)(^|[\\/])(trustedinstaller|services|svchost)\.exe$`)
	changesOld       = regexp.MustCompile(`(?i)^\s*(modified|modify|changed|change|updated|update|enabled|disabled)\s*$`)
)

// servicingOwnTask is true when the Windows update parts change a task of
// Windows itself and start nothing from outside the system folder.
func servicingOwnTask(event *core.SecurityEvent) bool {
	name := strings.ToLower(cmp.Or(getStringDetail(event, "name"), getStringDetail(event, "task_name")))
	if event.Type != "scheduled_task" || !strings.HasPrefix(name, `\microsoft\windows\`) || strings.Contains(name, "..") {
		return false
	}
	process := cmp.Or(getStringDetail(event, "process_name"), getStringDetail(event, "source_process"))
	if !servicingProgram.MatchString(process) || !servicingParent.MatchString(getStringDetail(event, "parent_process")) {
		return false
	}
	// A full path must lie where only the system writes.
	if p := strings.ToLower(process); strings.ContainsAny(p, `\/`) && !strings.HasPrefix(p, `c:\windows\`) {
		return false
	}
	if !changesOld.MatchString(cmp.Or(getStringDetail(event, "change_type"), getStringDetail(event, "action"))) {
		return false
	}
	command := getStringDetail(event, "command")
	return command == "" || installedProgram(command)
}
