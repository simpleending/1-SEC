package runtime

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/psscript"
)

// This file judges what the logs of Windows say: new services and tasks,
// scripts, erased logs, changed auditing, accounts and virus protection.

const (
	sameActionWithin = 2 * time.Minute // a command and its effect in a log
	keptActions      = 64
)

// windowsLogState keeps one cause from raising two alerts.
type windowsLogState struct {
	starts *core.RepeatedStarts
	once   repeats
	erased *core.ManyWatch // many logs erased at once
	locked *core.ManyWatch // many accounts locked at once

	mu      sync.Mutex
	actions []toldAction
}

// toldAction is a command or script that raised an alert.
type toldAction struct {
	host, text string
	severity   core.Severity
	at         time.Time
}

func newWindowsLogState() *windowsLogState {
	return &windowsLogState{starts: core.NewRepeatedStarts(), erased: core.NewManyWatch(10, 10*time.Minute, false), locked: core.NewManyWatch(5, 10*time.Minute, false)}
}

// toldDrivers remembers the drivers that an alert named, by computer and path.
type toldDrivers struct {
	mu   sync.Mutex
	last *lru.Cache[string, toldDriver]
}

type toldDriver struct {
	severity core.Severity
	hashes   []string // of the files that were there; not every record has one
}

func newToldDrivers() *toldDrivers {
	last, _ := lru.New[string, toldDriver](4096) // fails only for a size below one
	return &toldDrivers{last: last}
}

// add is true for a new path, another file at a known one, or a worse finding.
func (d *toldDrivers) add(path, hash string, severity core.Severity) bool {
	if d == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old, known := d.last.Get(path)
	another := hash != "" && !slices.Contains(old.hashes, hash)
	tell := !known || severity > old.severity || another && len(old.hashes) > 0
	if another {
		old.hashes = append(slices.Clone(old.hashes[max(len(old.hashes)-7, 0):]), hash)
	}
	d.last.Add(path, toldDriver{max(severity, old.severity), old.hashes})
	return tell
}

func shortHost(event *core.SecurityEvent) string {
	host, _, _ := strings.Cut(strings.ToLower(getStringDetail(event, "host_id")), ".")
	return host
}

// told remembers the command behind an alert.
func (s *windowsLogState) told(event *core.SecurityEvent, severity core.Severity) {
	text := getStringDetail(event, "command_line") + " " + getStringDetail(event, "script_excerpt")
	if s == nil || strings.TrimSpace(text) == "" {
		return
	}
	text = strings.ToLower(text[:min(len(text), 64<<10)] + " " + decodedCommand(text))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions = append(s.actions, toldAction{shortHost(event), text, severity, event.Timestamp})
	if len(s.actions) > keptActions {
		s.actions = append([]toldAction{}, s.actions[len(s.actions)-keptActions:]...)
	}
}

// explained reports whether an alert about a command already covers this effect
// in a log. A more serious effect is always told.
func (s *windowsLogState) explained(event *core.SecurityEvent, severity core.Severity, command *regexp.Regexp, names ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.actions {
		if a.host != shortHost(event) || a.severity < severity || event.Timestamp.Sub(a.at).Abs() > sameActionWithin || !command.MatchString(a.text) {
			continue
		}
		all := true
		for _, name := range names {
			all = all && name != "" && strings.Contains(a.text, strings.ToLower(name))
		}
		if all {
			return true
		}
	}
	return false
}

// decodedCommand returns the text of an encoded PowerShell command.
func decodedCommand(line string) string {
	m := encodedPowerShellFlag.FindStringSubmatch(line[:min(len(line), 64<<10)])
	if m == nil {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil {
		return ""
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	return string(utf16.Decode(units))
}

var (
	makesTask       = regexp.MustCompile(`\bschtasks\b|-scheduledtask\b|schedule\.service`)
	makesService    = regexp.MustCompile(`\bsc(\.exe)?["']?\s+(\\\\\S+\s+)?create\b|\bnew-service\b|\bpsexec|\bpaexec`)
	erasesLog       = regexp.MustCompile(`\bwevtutil\b|\bclear-eventlog\b|\.clearlog\(|\bclear-log\b`)
	changesDefender = regexp.MustCompile(`-mppreference\b|windows defender`)
	changesAudit    = regexp.MustCompile(`\bauditpol\b`)
	anyText         = regexp.MustCompile(``)
)

// handleWindowsLog judges the record types that only the logs of Windows have.
func (w *Watcher) handleWindowsLog(event *core.SecurityEvent) {
	switch event.Type {
	case "scheduled_task", "windows_service":
		w.handleWindowsStart(event)
	case "powershell_script":
		w.handleScript(event)
	case "log_cleared":
		w.handleClearedLog(event)
	case "audit_policy_change":
		if !w.windows.explained(event, core.SeverityMedium, changesAudit) {
			w.raiseAlert(event, core.SeverityMedium, "Windows Records Less Than Before",
				fmt.Sprintf("%q switched off auditing of: %s. What happens there is no longer written to the Security log. Administrators and policies do this too, so ask. MITRE ATT&CK T1685.001.",
					getStringDetail(event, "user"), getStringDetail(event, "removed")), "audit_policy_reduced")
		}
	case "protection_change":
		w.handleProtectionChange(event)
	case "account_change":
		w.handleAccountChange(event)
	case "share_write":
		if show, _ := w.windows.once.seen(event.Timestamp, event.SourceIP+"\x00"+getStringDetail(event, "path"), event.SourceIP, event.SourceIP, "", 10); show {
			w.raiseAlert(event, core.SeverityMedium, "Program Written To An Administrator Share",
				fmt.Sprintf("%q wrote %s from %s. Attackers copy their tools to the next computer this way, and so does software distribution. Check the address. MITRE ATT&CK T1021.002, T1570.",
					getStringDetail(event, "user"), truncate(getStringDetail(event, "path"), 200), event.SourceIP), "admin_share_program")
		}
	case "registry_change":
		w.handleRegistryChange(event)
	case "sysmon_lead":
		subject := getStringDetail(event, "pipe") + getStringDetail(event, "path")
		if show, _ := w.windows.once.seen(event.Timestamp, strings.Join([]string{shortHost(event), getStringDetail(event, "lead"), getStringDetail(event, "executable_path"), subject}, "\x00"),
			getStringDetail(event, "executable_path"), getStringDetail(event, "lead"), "", 10); show {
			w.raiseAlert(event, core.SeverityMedium, "Unusual Action Recorded By Sysmon",
				fmt.Sprintf("Program %s: %s (%s). Few ordinary programs do this. Check the program.", truncate(getStringDetail(event, "executable_path"), 200), getStringDetail(event, "lead"), truncate(subject, 200)), "sysmon_lead")
		}
	}
}

func (w *Watcher) handleScript(event *core.SecurityEvent) {
	rule, ok := psscript.ByID(getStringDetail(event, "script_rule"))
	if !ok {
		return
	}
	excerpt := getStringDetail(event, "script_excerpt")
	// PowerShell logs a command that was given at its start as a script too.
	start := strings.TrimSpace(excerpt)
	if len(start) > 24 && w.windows.explained(event, rule.Severity, anyText, start[len(start)/4:len(start)/4+len(start)/2]) {
		return
	}
	text := fmt.Sprintf("%s Part of the script: %s", rule.Why, truncate(excerpt, 240))
	if path := getStringDetail(event, "path"); path != "" {
		text += fmt.Sprintf(" File: %s.", truncate(path, 200))
	}
	if other := getStringDetail(event, "other_rules"); other != "" {
		text += fmt.Sprintf(" The same script also matched: %s.", other)
	}
	if getStringDetail(event, "script_cut") != "" {
		text += " Only a part of this script was checked."
	}
	w.raiseAlert(event, rule.Severity, rule.Title, text, rule.AlertType)
}

func (w *Watcher) handleClearedLog(event *core.SecurityEvent) {
	log := getStringDetail(event, "log")
	severity, lower := core.SeverityLow, strings.ToLower(log)
	switch {
	case lower == "security":
		severity = core.SeverityHigh
	case lower == "system", strings.Contains(lower, "powershell"), strings.Contains(lower, "sysmon"), strings.Contains(lower, "taskscheduler"), strings.Contains(lower, "windows defender"), strings.Contains(lower, "terminalservices"):
		severity = core.SeverityMedium
	}
	saved := ""
	if getStringDetail(event, "saved_first") != "" {
		saved = "It was saved to a file first, as administrators do. "
		severity = max(severity-1, core.SeverityLow)
	}
	host := shortHost(event)
	already := w.windows.erased.Full(host)
	if w.windows.erased.Add(host, lower) {
		w.raiseAlert(event, core.SeverityHigh, "Many Windows Logs Erased",
			fmt.Sprintf("%q erased ten or more logs within ten minutes. Attackers do this when they are done. MITRE ATT&CK T1685.005.", getStringDetail(event, "user")), "log_cleared")
		return
	}
	if already || w.windows.explained(event, severity, erasesLog, log) {
		return
	}
	// Erasing and then removing a log writes two records.
	if show, _ := w.windows.once.seen(event.Timestamp, fmt.Sprintf("erased\x00%s\x00%s\x00%d", host, lower, severity), lower, "erased", "", 0); !show {
		return
	}
	w.raiseAlert(event, severity, "Windows Log Erased",
		fmt.Sprintf("%q erased the log %s. %sAttackers erase logs to hide what they did. MITRE ATT&CK T1685.005.", getStringDetail(event, "user"), truncate(log, 200), saved), "log_cleared")
}

var wideExclusion = regexp.MustCompile(`(?i)^([a-z]:\\?\*?|\\|\*|%?(temp|tmp|appdata|localappdata|userprofile|public)%?\\?|[a-z]:\\(windows|users|programdata|temp|windows\\temp|users\\public|users\\[^\\]+(\\appdata(\\local(\\temp)?|\\roaming)?|\\downloads)?)\\?\*?|\.?\*?\.?(exe|dll|ps1|bat|cmd|vbs|js|scr)|(.*\\)?(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|explorer)\.exe)$`)

func (w *Watcher) handleProtectionChange(event *core.SecurityEvent) {
	change, setting, value := getStringDetail(event, "change"), getStringDetail(event, "setting"), getStringDetail(event, "value")
	product := getStringDetail(event, "product")
	severity, why := core.SeverityHigh, "Attackers do this before they bring their tools. Another virus scanner can also do it when it is installed."
	switch {
	case getStringDetail(event, "with_shutdown") != "":
		severity, why = core.SeverityLow, "Windows was told to shut down at about the same time, and then Sysmon stops too. Check that Sysmon runs again."
	case product == "Sysmon":
		severity, why = core.SeverityMedium, "Updates and administrators do this too."
	case product == "Windows": // a log
		severity, why = core.SeverityMedium, "What happens there is no longer written down. Attackers do this to hide, and administrators to save space."
	case strings.Contains(change, "exclusion"):
		severity, why = core.SeverityMedium, "Developers and installers do this too. Check the place."
		if wideExclusion.MatchString(value) {
			severity, why = core.SeverityHigh, "This leaves out a place or a kind of file that attackers use, which hardly any ordinary program needs."
		}
	case strings.Contains(change, "stopped by Tamper Protection"):
		severity, why = core.SeverityMedium, "The protection still works. Find out which program tried it."
	}
	var named []string
	for _, word := range []string{setting, value} {
		if word != "" && word != "paths" && word != "extensions" && word != "processes" {
			named = append(named, word)
		}
	}
	commands := changesDefender
	if product == "Windows" {
		commands, named = erasesLog, []string{getStringDetail(event, "log")}
	}
	if product != "Sysmon" && w.windows.explained(event, severity, commands, named...) {
		return
	}
	if show, _ := w.windows.once.seen(event.Timestamp, strings.Join([]string{shortHost(event), change, setting, value}, "\x00"), setting+value, product, "", 20); !show {
		return
	}
	what := change
	if setting+value != "" {
		what += ": " + strings.TrimSpace(setting+" "+truncate(value, 200))
	}
	w.raiseAlert(event, severity, "Protection Changed",
		fmt.Sprintf("%s: %s. %s MITRE ATT&CK T1685.", product, what, why), "protection_disabled")
}

func (w *Watcher) handleAccountChange(event *core.SecurityEvent) {
	account, by := getStringDetail(event, "account"), getStringDetail(event, "user")
	if weakened := getStringDetail(event, "weakened"); weakened != "" {
		w.raiseAlert(event, core.SeverityMedium, "Account Made Easier To Attack",
			fmt.Sprintf("%q changed the account %q: %s. Some old programs need this. If nobody knows why, undo it. MITRE ATT&CK T1098.", by, account, weakened), "account_weakened")
	}
	if getStringDetail(event, "action") == "locked" && w.windows.locked.Add(shortHost(event), strings.ToLower(account)) {
		w.raiseAlert(event, core.SeverityMedium, "Many Accounts Locked",
			fmt.Sprintf("Five or more accounts were locked within ten minutes, the latest is %q (from %s). Somebody may be guessing passwords, or a program may use old ones. MITRE ATT&CK T1110.", account, getStringDetail(event, "caller_computer")), "accounts_locked")
	}
}

// Programs that Windows starts before anybody signed in.
var helperDebugger = regexp.MustCompile(`(?i)\\(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe\\debugger$`)

func (w *Watcher) handleRegistryChange(event *core.SecurityEvent) {
	path, value, lead := getStringDetail(event, "path"), getStringDetail(event, "value"), getStringDetail(event, "lead")
	if strings.Contains(lead, "virus protection") && w.windows.explained(event, core.SeverityHigh, changesDefender) {
		return
	}
	severity := core.SeverityMedium
	switch {
	case helperDebugger.MatchString(path), strings.Contains(lead, "without asking"):
		severity = core.SeverityHigh
	case strings.HasSuffix(strings.ToLower(path), "servicedll") && installedProgram(value):
		return // an installer adds a service
	}
	if show, _ := w.windows.once.seen(event.Timestamp, strings.Join([]string{shortHost(event), path, value}, "\x00"), path, lead, "", 10); show && !w.startSeen.again("events", startKey(event), "", severity) {
		// The watch can judge the same value higher. This alert showed it already.
		w.startSeen.again("events", settingKey(shortHost(event), path, value), "", core.SeverityHigh)
		w.raiseAlert(event, severity, "Guarded Windows Setting Changed",
			fmt.Sprintf("%s: %s. Value: %s. Program: %s. MITRE ATT&CK T1112, T1546, T1547.", lead, truncate(path, 250), truncate(core.RedactCommandLine(value), 200), truncate(getStringDetail(event, "executable_path"), 200)), "registry_guarded")
	}
}

var (
	// The command of a service or task, with what it does.
	scriptStarter  = regexp.MustCompile(`(?i)(^|[\\/"'\s,(&|])(powershell|pwsh|cmd|mshta|wscript|cscript|regsvr32|rundll32|msbuild|installutil|python[\d.]*|node)(\.exe)?(["'\s,)]|$)|%comspec%`)
	sendsOutput    = regexp.MustCompile(`(?i)>+\s*\\\\[^\\\s]+\\(pipe|admin\$|[a-z]\$)(\\|\s|$)`)
	echoToPipe     = regexp.MustCompile(`(?i)\becho\b[^|&]*>\s*\\\\\.\\pipe\\`)
	fetches        = regexp.MustCompile(`(?i)downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\b(iwr|irm|iex)\b|urlcache|\bbitsadmin\b.*/transfer|https?://|scrobj\.dll|javascript:|vbscript:`)
	worldPlace     = regexp.MustCompile(`(?i)[\\/](temp|tmp|downloads|perflogs|\$recycle\.bin)[\\/]|[\\/]users[\\/]public[\\/]|%(temp|tmp|public)%|\$env:(temp|tmp|public)\b`)
	remoteProgram  = regexp.MustCompile(`(?i)^"?\\\\[^\\?.][^\\]*\\`)
	remoteTool     = regexp.MustCompile(`(?i)\b(psexesvc|remcomsvc|paexec|csexecsvc|winexesvc)`)
	windowsRoot    = regexp.MustCompile(`(?i)^"?([a-z]:\\windows|%systemroot%|%windir%|\\systemroot)\\[^\\"]+\.exe`)
	installedPlace = regexp.MustCompile(`(?i)^"?(c:\\windows|%systemroot%|%windir%|\\systemroot)\\(system32|syswow64|servicing|microsoft\.net|winsxs|systemapps|ccm|ccmsetup|immersivecontrolpanel)\\|^"?(c:\\programdata|%programdata%)\\microsoft\\windows defender\\platform\\|^"?%programfiles(\(x86\))?%\\|^"?c:\\program files( \(x86\))?\\`)
	ownAppFolder   = regexp.MustCompile(`(?i)\\appdata\\(?:local|roaming)\\(?:programs\\)?([^\\]+)\\`)
	systemLibrary  = regexp.MustCompile(`(?i)^"?(\S*\\)?(rundll32|regsvr32)(\.exe)?"?\s+(/\w+\s+)*"?((c:\\windows|%systemroot%|%windir%)\\system32\\)?[\w.-]+(\.dll|\.ocx|\.cpl)?"?\s*(,|$|\s)`)
)

// Programs of Windows that fetch from an address, and a program that only asks it.
var (
	windowsFetcher = regexp.MustCompile(`(?i)(^|[\\/"'\s,(&|])(msiexec|certutil|bitsadmin|certreq|ieexec|hh|presentationhost)(\.exe)?(["'\s]|$)`)
	netAddress     = regexp.MustCompile(`(?i)\bhttps?:[\\/]`)
	asksAddress    = regexp.MustCompile(`(?i)(^|[\\/"'\s,(&|])(curl|wget)(\.exe)?(["'\s]|$)`)
	movesFile      = regexp.MustCompile(`\s(-[a-zA-Z]*[oOTF]|--(output|remote-name|upload-file|form)\S*)(\s|$)|[\s="']@["']?[\w.\\/%:]`)
	toNothing      = regexp.MustCompile(`(?i)\s(nul|/dev/null)["']?(\s|$)`)
)

// A script on a local disk that gets an address as its argument, and a request
// whose answer goes nowhere. The commands of several actions stand one after the
// other with " && " between them, and then none of this holds.
var (
	shellStart   = `^"?(?:[^"|;&<>()]*[\\/])?(?:powershell|pwsh)(?:\.exe)?"?\s+(?:-(?:noprofile|nop|nologo|noninteractive|noni|(?:executionpolicy|ep|ex)\s+\w+|(?:windowstyle|w)\s+\w+)\s+)*`
	localScript  = regexp.MustCompile(`(?i)` + shellStart + `-f(?:ile)?\s+(?:"[a-z]:\\[^"]+\.ps1"|[a-z]:\\[^\s"]+\.ps1)(?:\s|$)|^"?(?:[^"|;&<>()]*[\\/])?(?:node|python[\d.]*|wscript|cscript)(?:\.exe)?"?\s+(?://\w+\s+)*(?:"[a-z]:\\[^"]+\.(?:[mc]?js|pyw?|vbs|wsf)"|[a-z]:\\[^\s"]+\.(?:[mc]?js|pyw?|vbs|wsf))(?:\s|$)`)
	plainRequest = regexp.MustCompile(`(?i)` + shellStart + `(?:-c(?:ommand)?\s+)?["']?(?:invoke-webrequest|invoke-restmethod|iwr|irm)\s+(?:-uri\s+)?["']?https?://[^\s"'|;&<>()$]+["']?(?:\s+-(?:usebasicparsing|(?:method|timeoutsec)\s+\w+))*(?:\s*\|\s*out-null|\s*>\s*\$null)?["']?$`)
)

func onlyNamesAddress(command string) bool {
	return !strings.Contains(command, " && ") && (localScript.MatchString(command) || plainRequest.MatchString(command))
}

// relativeFile is a program, library or script without a folder.
var (
	relativeFile = regexp.MustCompile(`(?i)(^|[\s"',=(])(\.[\\/])?([\w.~$-]+\.(exe|com|scr|dll|ocx|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py|msi))\b`)
	windowsOwn   = regexp.MustCompile(`(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|msiexec|certutil|bitsadmin|curl|schtasks|sc|reg|net|robocopy|xcopy|python[\d.]*|node)\.exe$|^(shell32|user32|printui|powrprof|setupapi|advpack|ieadvpack|url|zipfldr|davclnt|syssetup)\.dll$`)
)

// inFolder writes the folder of a task before the names that have none, as
// Windows does when it looks for them.
func inFolder(command, folder string) string {
	folder = strings.TrimRight(strings.Trim(strings.TrimSpace(folder), `"`), `\/`)
	if folder == "" {
		return command
	}
	return relativeFile.ReplaceAllStringFunc(command, func(text string) string {
		m := relativeFile.FindStringSubmatch(text)
		if windowsOwn.MatchString(m[3]) {
			return text
		}
		return m[1] + folder + `\` + m[3]
	})
}

// gradeWindowsStart judges the command of a new service or task. No text means
// that the command is ordinary.
func gradeWindowsStart(name, command string, service bool) (severity core.Severity, why string) {
	trimmed := strings.TrimSpace(command)
	starter := scriptStarter.MatchString(trimmed)
	switch {
	case trimmed == "":
		return core.SeverityLow, "The log does not say what it starts."
	case service && echoToPipe.MatchString(trimmed):
		return core.SeverityCritical, "It writes one line into a pipe, which gives an attack tool the rights of Windows itself. Nothing else does this."
	case sendsOutput.MatchString(trimmed):
		return core.SeverityHigh, "It sends the output of a command to another program or computer, as tools for remote control do."
	case starter && hidesWhat.MatchString(" "+trimmed):
		return core.SeverityHigh, "The command is encoded, so nobody can see what it does."
	case starter && fetches.MatchString(trimmed) && !onlyNamesAddress(trimmed):
		return core.SeverityHigh, "It runs something from the network at every start."
	case windowsFetcher.MatchString(trimmed) && (netAddress.MatchString(trimmed) || fetches.MatchString(trimmed)):
		return core.SeverityHigh, "It uses a program of Windows to fetch something from the network at every start."
	case starter && worldPlace.MatchString(trimmed):
		return core.SeverityHigh, "It runs a script from a folder where everybody can put files."
	case remoteProgram.MatchString(trimmed):
		return core.SeverityHigh, "It starts a program from another computer."
	case service && remoteTool.MatchString(name+" "+trimmed):
		return core.SeverityMedium, "This is a tool that runs commands from another computer. Administrators use it, and attackers too."
	case !starter && asksAddress.MatchString(trimmed) && netAddress.MatchString(trimmed):
		if movesFile.MatchString(trimmed) && !toNothing.MatchString(trimmed) {
			return core.SeverityMedium, "It downloads or sends a file at every start."
		}
		return core.SeverityLow, "It calls an address at every start. Monitoring does this too."
	case systemLibrary.MatchString(trimmed) && !openPlace.MatchString(trimmed):
		return 0, ""
	case starter && openPlace.MatchString(trimmed):
		return core.SeverityMedium, "It runs a script from the folder of a user."
	case starter && service:
		return core.SeverityMedium, "A service starts a command line. Services are normally programs of their own."
	case worldPlace.MatchString(trimmed):
		return core.SeverityMedium, "It starts a program from a folder where everybody can put files."
	case ownAppFolder.MatchString(trimmed):
		// Many programs install themselves there and add a task for updates.
		if folder := ownAppFolder.FindStringSubmatch(trimmed)[1]; !service && len(folder) > 3 && strings.Contains(strings.ToLower(strings.ReplaceAll(name, " ", "")), strings.ToLower(strings.ReplaceAll(folder, " ", ""))) {
			return core.SeverityLow, "The program lies in the folder of a user and carries the name of the task."
		}
		return core.SeverityMedium, "It starts a program from the folder of a user."
	case starter:
		return core.SeverityLow, "It runs a script."
	case service && windowsRoot.MatchString(trimmed):
		if strings.Contains(strings.ToLower(programOf(strings.ToLower(trimmed))), `\`+strings.ToLower(name)+".exe") {
			return core.SeverityLow, "The program lies directly in the folder of Windows."
		}
		return core.SeverityMedium, "The program lies directly in the folder of Windows, where tools for remote control put theirs."
	case installedPlace.MatchString(trimmed) && !strings.Contains(trimmed, `\..\`):
		return 0, ""
	}
	return core.SeverityLow, "The program lies outside the usual folders."
}

func (w *Watcher) handleWindowsStart(event *core.SecurityEvent) {
	name, command := getStringDetail(event, "name"), getStringDetail(event, "command")
	service := event.Type == "windows_service"
	if getStringDetail(event, "com_handler") != "" {
		return // a part of Windows or of an installed program, which has no command
	}
	folder := getStringDetail(event, "working_directory")
	severity, why := gradeWindowsStart(name, inFolder(command, folder), service)
	if why == "" {
		return
	}
	what, creates, kind, title := "scheduled task", makesTask, "windows_task", "New Scheduled Task"
	if service {
		what, creates, kind, title = "service", makesService, "windows_service_created", "New Windows Service"
	}
	short := strings.Trim(name[strings.LastIndexByte(name, '\\')+1:], " ")
	if w.windows.explained(event, severity, creates, short) || w.startSeen.again("events", startKey(event), startProgramKey(event), severity) {
		return
	}
	if folder != "" {
		folder = " in the folder " + truncate(folder, 200)
	}
	w.raiseAlert(event, severity, title,
		fmt.Sprintf("The %s %q was %s (account: %s). It starts: %s%s. %s MITRE ATT&CK %s.", what, truncate(name, 200), getStringDetail(event, "action"), getStringDetail(event, "user"),
			truncate(shownCommandLine(event, command), 200), folder, why, map[bool]string{true: "T1543.003, T1569.002", false: "T1053.005"}[service]), kind)
}
