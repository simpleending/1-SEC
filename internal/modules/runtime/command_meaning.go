package runtime

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// The same words stand in ordinary commands and in attacks. These checks look
// at what a command does with them. Command lines from the system carry no
// quotes, those from other tools often do.

var (
	shellDevice = regexp.MustCompile(`/dev/(tcp|udp)/`)
	// Health checks only open the device or send text through it. A shell that
	// takes its commands from there is under somebody else's control.
	shellOnDevice = regexp.MustCompile(`\b(ba|z|k|da)?sh\s+(-\S+\s+)*-\w*i\b|(^|\D)0[<>]&\d|\s<&1\b|` +
		`\b(ba|z|k|da)?sh(\s+-[abd-zA-Z]+)*\s*(\d?<\s*/dev/(tcp|udp)/|\d?<&\s*\d|\d?>&\s*/dev/(tcp|udp)/)|` +
		`/dev/(tcp|udp)/[^;&]*\|\s*(sudo\s+)?(\S*/)?(ba|z|k|da)?sh\b|<&\s*\d+[^;]*\|\s*(sudo\s+)?(\S*/)?(ba|z|k|da)?sh\b|` +
		`\bwhile\s+read\b[^;]*;\s*do\s+(eval\s+)?["']?(\$|\x60)`)
	// A socket whose text is run as a command.
	socketCommands = regexp.MustCompile(`(?i)(\brecv\(.*\b(exec|eval|popen|subprocess|system)\b|\b(exec|eval|popen|system|check_output|call|run)\s*\(.*\brecv\()`)
	namedPipeShell = regexp.MustCompile(`(?i)\b(mkfifo|mknod)\s.*\b(ba|z|k|da)?sh\b.*\b(nc|ncat|netcat|telnet|openssl|socat)\b`)
)

func shellThroughNetwork(line string) bool {
	return shellDevice.MatchString(line) && shellOnDevice.MatchString(line) ||
		namedPipeShell.MatchString(line) ||
		inlineSocket.MatchString(line) && (shellHandover.MatchString(line) || socketCommands.MatchString(line))
}

var (
	loadPath      = regexp.MustCompile(`(?i)\b(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|PYTHONPATH)=("[^"]*"|'[^']*'|[^\s;|&]*)`)
	writableByAll = regexp.MustCompile(`(?i)^(/private)?/(tmp|var/tmp|dev/shm)(/|$)|[\\/]appdata[\\/]local[\\/]temp([\\/]|$)|^[a-z]:[\\/]windows[\\/]temp([\\/]|$)`)
	builtFolder   = regexp.MustCompile(`^/(usr|lib\d*|opt|snap|nix|app|system|library)(/|$)|^[^/\\]+$|^\$`) // a name without a folder is found in the system folders
)

// gradeLoadPath judges which folders a command adds to the places where
// programs look for code. A forced library is worse than one more folder.
func gradeLoadPath(line string) core.Severity {
	worst := core.SeverityInfo
	for _, m := range loadPath.FindAllStringSubmatch(line, -1) {
		forced := strings.Contains(strings.ToUpper(m[1]), "PRELOAD") || strings.Contains(strings.ToUpper(m[1]), "AUDIT") || strings.Contains(strings.ToUpper(m[1]), "INSERT")
		for _, place := range strings.FieldsFunc(strings.Trim(m[2], `"'`), func(r rune) bool { return r == ':' || r == ';' || r == ' ' }) {
			grade := core.SeverityInfo
			switch open := writableByAll.MatchString(place); {
			case open && forced:
				grade = core.SeverityHigh
			case open || forced && !builtFolder.MatchString(strings.ToLower(place)):
				grade = core.SeverityMedium
			}
			worst = max(worst, grade)
		}
	}
	return worst
}

var (
	relayPrograms = []string{"nc", "ncat", "netcat", "socat"}
	relayServes   = regexp.MustCompile(`(?i)\s-[a-z]*[elck]|\||<|>|\b(exec|system|shell):|-listen:|-l(isten)?:`)
	relayLocal    = regexp.MustCompile(`(?i)\s(localhost|127\.\d+\.\d+\.\d+|::1)\s|\s-\w*U\w*\s|\s(unix(-connect)?:|)/(var/)?run/\S+|\s-X\s*(connect|4|5)\b`)
	mailProgram   = regexp.MustCompile(`^(\S*/)?(ba|da|z|k)?sh\s+-c\s+["']?(/usr/s?bin/|/usr/lib/)?(sendmail|msmtp|esmtp|mail|less|more|most)\b[^;|&\x60$<>\n]*$`)
	// Programs that websites start to work on pictures, films and documents.
	siteHelper = regexp.MustCompile(`^(\S*/)?(ba|da|z|k)?sh\s+-c\s+["']?(/usr/(local/)?bin/)?(convert|magick|identify|mogrify|ffmpeg|ffprobe|gs|wkhtmltopdf|wkhtmltoimage|pdftotext|pdfinfo|pdftoppm|exiftool|soffice|libreoffice|jpegoptim|optipng|pngquant|gifsicle|cwebp|svgo|unoconv|antiword|catdoc|clamdscan|clamscan)\b[^;|&\x60$<>\n]*$`)
)

// gradeSuspicious says how serious a listed program or parent is in this use.
func gradeSuspicious(name, line string) core.Severity {
	switch name = programName(name); {
	case mailProgram.MatchString(line):
		return core.SeverityInfo
	case siteHelper.MatchString(line):
		return core.SeverityLow
	case !slices.Contains(relayPrograms, name) || line == "" || relayServes.MatchString(line):
		return core.SeverityHigh
	case relayLocal.MatchString(line + " "):
		return core.SeverityInfo
	}
	for _, word := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == ':' || r == ',' }) {
		if addr, err := netip.ParseAddr(word); err == nil && !addr.IsPrivate() && !addr.IsLoopback() {
			return core.SeverityMedium
		}
	}
	return core.SeverityLow
}

var (
	linkCommand = regexp.MustCompile(`(^|[;&|(\s/])ln\s((\s*(-\S+|"[^"]*"|'[^']*'|[^\s;&|]+))+)`)
	ownFile     = regexp.MustCompile(`(^|[/\s"'])\.(git|kube|aws|docker)/`)
)

// linkedParts gives the arguments of a symbolic link command, and nothing of
// the commands around it.
func linkedParts(line string) string {
	var parts []string
	for _, m := range linkCommand.FindAllStringSubmatch(line, -1) {
		symbolic := false
		for _, arg := range strings.Fields(m[2]) {
			symbolic = symbolic || arg == "--symbolic" || strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "s")
		}
		if symbolic {
			parts = append(parts, m[2])
		}
	}
	return strings.Join(parts, " ")
}

// downloadHook is a yt-dlp option whose command does more than move the film.
var downloadHook = regexp.MustCompile(`--(netrc-cmd|alias-expand|plugin-dirs)|\b(curl|wget|nc|ncat|base64|eval|powershell|python[\d.]*|perl|(ba|z|da|k)?sh)\b\s|/dev/tcp/|\x60|\$\(`)
