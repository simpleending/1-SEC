package runtime

import (
	"cmp"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// Administrators and installers use these all day. They count when they work
	// on a file from an open folder, on another program, or on a guarded setting.
	everydayTools = regexp.MustCompile(`^(reg|sc|schtasks|netsh|forfiles|csc|expand|extrac32|makecab|wsl|bash|control|explorer|replace|certutil|findstr)$`)
	// These only look around. One of them is nothing, many in a row are a burglar.
	looksAround = regexp.MustCompile(`^(net|nltest|dsquery|whoami|tasklist|wmic)$`)

	oddPart = regexp.MustCompile(`(?i)https?:|\\\\[\w.$-]+\\|/dev/tcp|\\temp\\|\\tmp\\|%\w*(temp|appdata)%|\\appdata\\|\\programdata\\|\\users\\public\\|\\downloads\\|\\perflogs\\|\b(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl|wget)\b|\s-enc?\s`)

	guardedSetting = regexp.MustCompile(`(?i)\\(winlogon|image file execution options|silentprocessexit|appcertdlls|securityproviders|terminal server|ms-settings|mscfile)\b|\\control\\lsa\b|\\lsass\.exe\b|appinit_dlls|windows defender\\exclusions|enablelua\b|localaccounttokenfilterpolicy|userinitmprlogonscript|hk(lm|ey_local_machine)\\"?(sam|security|system)"?(\s|$)`)
	opensDoor      = regexp.MustCompile(`(?i)\bportproxy\b.*\b(add|set)\b|\bstate\s+off\b|\bopmode\b.*\bdisable\b|\blocalgroup\b.*\s/add\b|\bdeny\w*\b.*/d\s+0\b`)
)

// gradeLOLBin weighs a system program by what it was asked to do.
func (w *Watcher) gradeLOLBin(event *core.SecurityEvent, program, line, technique string) (core.Severity, string) {
	program = programName(program)
	switch {
	case opensDoor.MatchString(line) || program == "reg" && guardedSetting.MatchString(line):
		return core.SeverityHigh, ""
	case looksAround.MatchString(program) && !strings.HasPrefix(technique, "Remote"):
		host := cmp.Or(getStringDetail(event, "hostname"), getStringDetail(event, "host_id"), event.SourceIP)
		if w.lookedAround.Add(host, technique) {
			return core.SeverityHigh, "It is the fourth different question about accounts and computers within 15 minutes. Attackers do this first on a new computer. "
		}
		return core.SeverityLow, "Administrators do this too. "
	case everydayTools.MatchString(program) && !oddPart.MatchString(withoutProgram(line)):
		return core.SeverityLow, "Administrators and installers do this too. "
	}
	return core.SeverityHigh, ""
}

// withoutProgram drops the program itself from the line, so that its own name
// or folder does not count against it.
func withoutProgram(line string) string {
	line = strings.TrimSpace(line)
	if rest, ok := strings.CutPrefix(line, `"`); ok {
		_, rest, _ = strings.Cut(rest, `"`)
		return rest
	}
	_, rest, _ := strings.Cut(line, " ")
	return rest
}

func newLookAround() *core.ManyWatch { return core.NewManyWatch(4, 15*time.Minute, true) }
