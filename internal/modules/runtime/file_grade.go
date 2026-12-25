package runtime

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	switchedOff   = regexp.MustCompile(`(?i)^(false|off|0)$`)
	stateChanged  = regexp.MustCompile(`(?i)\b(state\s+changed|switched\s+off|turned\s+off|disabled|enroll?ed)\b`)
	onlyRestarted = regexp.MustCompile(`(?i)^\s*(re)?(start|load)(ed)?\s*$|^\s*(try-)?(restart|reload)`)

	// Folders where anybody can put a file, and folders a web server reads from.
	looseFolder = regexp.MustCompile(`(?i)(^|/)(tmp|temp|dev/shm|downloads|perflogs|appdata|programdata|users/public|\$recycle\.bin)/`)
	webFolder   = regexp.MustCompile(`(?i)/(www|wwwroot|htdocs|html|public_html|webapps|inetpub|layouts|uploads?|wp-content)/`)
	webScript   = regexp.MustCompile(`(?i)\.(php|jsp|asp|aspx|ashx|hta)$`)
	systemPlace = regexp.MustCompile(`(?i)^(/usr/|/bin/|/sbin/|/lib|/etc/|/boot/|/system/)|/windows/`)
	plainScript = regexp.MustCompile(`(?i)\.(py|rb|pl|sh|ps1|bat|php|asp|aspx|jsp)$`)
	installs    = regexp.MustCompile(`(?i)^(.*[/\\])?(dpkg|rpm|dnf|yum|apt|apt-get|zypper|pacman|apk|snapd|flatpak|unattended-upgr\S*|msiexec|trustedinstaller|tiworker|installd|softwareupdated|installer|rustc|cargo|link|ld|lld|cl|gcc|g\+\+|clang|go|compile|javac|msbuild|dotnet|csc|make|ninja|git|npm|yarn|pnpm|node|pip3?|uv|gradle|mvn)(\.exe)?$`)
)

// gradeProgramFile weighs where a program or script was written, and by what.
// Installers and compilers write thousands of them on an ordinary day.
func gradeProgramFile(path, process string) (core.Severity, string) {
	path = strings.ReplaceAll(path, `\`, "/")
	switch {
	case webFolder.MatchString(path) && webScript.MatchString(path) && !strings.HasSuffix(strings.ToLower(process), "git"):
		return core.SeverityHigh, "A web server runs scripts in this folder for every visitor. MITRE ATT&CK T1505.003."
	case looseFolder.MatchString(path):
		return core.SeverityHigh, "Anybody can put files in this folder, and attackers start their programs from there. MITRE ATT&CK T1204."
	case installs.MatchString(process):
		return core.SeverityLow, "An installer or a compiler wrote it, which is their work."
	case systemPlace.MatchString(path):
		return core.SeverityHigh, "It belongs to the system, and no installer is known to have written it. MITRE ATT&CK T1036.005."
	case process == "":
		return core.SeverityHigh, "The report does not say which program wrote it."
	case plainScript.MatchString(path):
		return core.SeverityLow, "People edit scripts in their own folders all day."
	}
	return core.SeverityMedium, "Check who put it there."
}
