package runtime

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// Programs whose memory holds passwords, keys or sign-in tokens.
	passwordHolder = regexp.MustCompile(`(?i)(lsass|lsaiso|winlogon|wininit|csrss|services|svchost|vault|ntds|keepass|1password|bitwarden|lastpass|dashlane|chrome|msedge|firefox|brave|opera|outlook|thunderbird|teams|slack|ssh|putty|pageant|mstsc|rdp)`)
	// Windows in which a person types. Remote attack tools do not start from these.
	ownWindow = regexp.MustCompile(`^(windowsterminal|devenv|code|rider64|idea64|pycharm64|windbg|dbgx\.shell|explorer)$`)
	// Flags of the dump tool that take a value of their own.
	dumpValueFlag = regexp.MustCompile(`(?i)^[-/](n|s|c|cl|m|ml|p|pl|f|fx|dc|d)$`)
)

// ownProgramDump reports a developer who saves the memory of a program named on
// the line, which holds no passwords. A process number could be any program.
func ownProgramDump(parent, line string) bool {
	if !ownWindow.MatchString(programName(parent)) || strings.Contains(strings.ToLower(line), "lsass") {
		return false
	}
	words := strings.Fields(strings.ReplaceAll(line, `"`, " "))
	at := 0
	for at < len(words) && !strings.HasPrefix(programName(words[at]), "procdump") {
		at++
	}
	var named []string
	for at++; at < len(words); at++ {
		word := words[at]
		switch lower := strings.ToLower(word); {
		case lower == "-i" || lower == "-u" || lower == "-x" || lower == "/i" || lower == "/u" || lower == "/x":
			return false // installs itself for every crash, or starts a program
		case dumpValueFlag.MatchString(word):
			at++
		case !strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "/"):
			named = append(named, word)
		}
	}
	if len(named) == 0 || strings.Trim(named[0], "0123456789") == "" || strings.ContainsAny(named[0], "*?%$") || passwordHolder.MatchString(named[0]) {
		return false
	}
	return len(named) < 2 || !strings.HasPrefix(named[len(named)-1], `\\`) // not written to another computer
}

var otherInjection = map[string]bool{"reflective_loading": true, "process_hollowing": true, "module_stomping": true, "apc_injection": true, "thread_hijacking": true, "early_bird": true}

// signedLibrary reports a signed program that loads a library from a folder only
// administrators can write to, as security products do in every program.
func signedLibrary(event *core.SecurityEvent) bool {
	if event.Type != "dll_injection" || otherInjection[getStringDetail(event, "technique")] {
		return false
	}
	signature := strings.ToLower(getStringDetail(event, "vendor_level") + " " + getStringDetail(event, "signature_status") + " " + getStringDetail(event, "signature"))
	signed := strings.Contains(signature, "signed") || strings.Contains(signature, "valid") || strings.Contains(signature, "verified") ||
		strings.EqualFold(getStringDetail(event, "signed"), "true") || strings.EqualFold(getStringDetail(event, "signature_valid"), "true")
	if !signed || weakSignature.MatchString(signature) || strings.EqualFold(getStringDetail(event, "signed"), "false") {
		return false
	}
	library := firstStringDetail(event, "path", "dll_path", "library_path", "module_path")
	source, target := getStringDetail(event, "source_process"), getStringDetail(event, "target_process")
	return installedProgram(`"`+library+`"`) && !interpreter.MatchString(strings.ToLower(source[strings.LastIndexAny(source, `/\`)+1:])) &&
		!strings.Contains(strings.ToLower(target), "lsass")
}

var (
	createsTask = regexp.MustCompile(`(?i)\bschtasks(\.exe)?["']?\s[^|&]{0,800}?/create\b`)
	taskRuns    = regexp.MustCompile(`(?i)\s/tr[\s:]+(.{1,1000})`)
	nextFlag    = regexp.MustCompile(`(?i)\s/(sc|tn|st|ru|rp|rl|mo|sd|ed|et|du|ri|delay|ec|it|np|f)(\s|$)`)
	openPlace   = regexp.MustCompile(`(?i)[\\/](users|temp|tmp|perflogs|\$recycle\.bin)[\\/]|\\programdata\\[^\\/]+$|%(userprofile|appdata|localappdata|temp|tmp|public|homepath)%|\$env:(temp|tmp|appdata|localappdata|userprofile|public)\b`)
	hidesWhat   = regexp.MustCompile(`(?i)\s[-/]e(c|nc\w*)\s+["']?[a-z0-9+/=]{8,}|(powershell|pwsh)(\.exe)?\b.*\s[-/]e\s+["']?[a-z0-9+/=]{16,}|frombase64string`)
)

// taskFromOpenPlace reports a scheduled task that starts something anybody could
// have put there, or a command nobody can read.
func taskFromOpenPlace(line string) bool {
	if !createsTask.MatchString(line) {
		return false
	}
	m := taskRuns.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	runs := m[1]
	if end := nextFlag.FindStringIndex(runs); end != nil {
		runs = runs[:end[0]]
	}
	return openPlace.MatchString(runs) || hidesWhat.MatchString(" "+runs)
}
