package runtime

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// The same words stand in ordinary commands and in attacks. These checks look
// at what a command does with them. Command lines from the system carry no
// quotes, those from other tools often do.

var (
	loadPath      = regexp.MustCompile(`(?i)\b(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|PYTHONPATH)=("[^"]*"|'[^']*'|[^\s;|&]*)`)
	writableByAll = regexp.MustCompile(`(?i)^(/private)?/(tmp|var/tmp|dev/shm)(/|$)|[\\/]appdata[\\/]local[\\/]temp([\\/]|$)|^[a-z]:[\\/]windows[\\/]temp([\\/]|$)`)
	// A name without a folder is found in the system folders. The variables
	// stand for what was set before, or for folders of the program itself.
	builtFolder = regexp.MustCompile(`^/(usr|lib\d*|opt|snap|nix|app|system|library)(/|$)|^[^/\\$]+$|^\$\{?(ld_\w+|pythonpath|dyld_\w+|snap\w*|appdir|origin|lib)\b`)
)

// gradeLoadPath judges which folders a command adds to the places where
// programs look for code. A forced library is worse than one more folder.
func gradeLoadPath(line string) core.Severity {
	worst := core.SeverityInfo
	for _, m := range loadPath.FindAllStringSubmatch(line, -1) {
		forced := strings.Contains(strings.ToUpper(m[1]), "PRELOAD") || strings.Contains(strings.ToUpper(m[1]), "AUDIT") || strings.Contains(strings.ToUpper(m[1]), "INSERT")
		for _, place := range strings.FieldsFunc(strings.Trim(m[2], `"'`), func(r rune) bool { return r == ':' || r == ';' || r == ' ' }) {
			if strings.HasPrefix(place, "/") {
				place = path.Clean(place)
			}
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
	relayServes   = regexp.MustCompile(`(?i)\s-[a-z]*[elck]|\s--(listen|exec|sh-exec|lua-exec|keep-open)\b|\||<|>|\b(exec|system|shell):|-listen:|-l(isten)?:`)
	relayLocal    = regexp.MustCompile(`\s(localhost|127\.\d+\.\d+\.\d+|::1)\s|\s-\w*U\w*\s|(?i:\s(unix(-connect)?:|)/(var/)?run/\S+)|\s-\w*x\s*\S+:\d+\s`) // -x is ssh that goes through a proxy
	publicName    = regexp.MustCompile(`(?i)^[a-z\d-]+(\.[a-z\d-]+)*\.[a-z]{2,}$`)
	privateName   = regexp.MustCompile(`(?i)\.(local|localdomain|internal|intranet|lan|home|corp|svc|cluster|test)$`)
	// How PHP sends a mail, and how database programs show a long answer.
	mailProgram = regexp.MustCompile(`^(\S*/)?(ba|da|z|k)?sh\s+-c\s+["']?(/usr/s?bin/|/usr/lib/)?((sendmail|msmtp|esmtp)(\s+(-t|-i|-oi|-oem|-bs|-f\s*["']?[\w.@+=-]+["']?|--))*|mail(\s+(-s\s+(\S+|"[^"]*"|'[^']*')|-r\s+\S+|[\w.+-]+@[\w.-]+))+|(less|more|most)(\s+-\w+)*)\s*["']?$`)
	// Programs that websites start to work on pictures, films and documents.
	siteHelper = regexp.MustCompile(`^(\S*/)?(ba|da|z|k)?sh\s+-c\s+["']?(/usr/(local/)?bin/)?(convert|magick|identify|mogrify|ffmpeg|ffprobe|gs|wkhtmltopdf|wkhtmltoimage|pdftotext|pdfinfo|pdftoppm|exiftool|soffice|libreoffice|jpegoptim|optipng|pngquant|gifsicle|cwebp|svgo|unoconv|antiword|catdoc|clamdscan|clamscan)\b[^;|&\x60$<>\n]*$`)
)

var (
	shellNames = []string{"sh", "bash", "dash", "zsh", "ksh", "ash"}
	// Picture programs can run commands and write a page that the website runs.
	helperTrick = regexp.MustCompile(`(?i)%pipe%|\b(ephemeral|msl|text|label|caption|url|https?|vid):|@/|-dNOSAFER|--exec|\.(php\d?|phtml|phar|jspx?|aspx?|cgi|pl|py|sh|htaccess)\b`)
	// Websites ask for their version or run their own jobs, and a database
	// copies itself to another server.
	siteJob = regexp.MustCompile(`^(\S*/)?(ba|da|z|k)?sh\s+-c\s+["']?(git\s+(rev-parse|describe|log|status|show|branch|tag)\b|(\S*/)?php[\d.]*\s+(\S*/)?artisan\s+(schedule|queue|cache|config|route|view):|(/usr/(local/)?bin/)?wsrep_sst_\w+\b)[^;|&\x60$<>\n]*$`)
	ownPage = regexp.MustCompile(`^(\S*/)?(perl|python[\d.]*|ruby|(ba|da)?sh)\s+(-\w+\s+)?/usr/(lib|share|local)/\S*cgi\S*$`)
)

// gradeSuspicious says how serious a listed program or parent is in this use.
func gradeSuspicious(name, line string) core.Severity {
	name = programName(name)
	shell := slices.Contains(shellNames, name)
	switch {
	case shell && mailProgram.MatchString(line):
		return core.SeverityInfo
	case shell && siteHelper.MatchString(line) && !helperTrick.MatchString(line), shell && siteJob.MatchString(line),
		ownPage.MatchString(line) && !strings.Contains(line, ".."):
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
		if publicName.MatchString(word) && !privateName.MatchString(word) {
			return core.SeverityMedium
		}
	}
	return core.SeverityLow
}

var (
	linkCommand = regexp.MustCompile(`(^|[;&|(\s/"'\x60])ln\s((\s*(-\S+|"[^"]*"|'[^']*'|[^\s;&|]+))+)`)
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
var downloadHook = regexp.MustCompile(`--(netrc-cmd|alias-expand|plugin-dirs)|--exec\S*[\s=]+["']?(\w+:)?\s*(node|ruby|php|lua|osascript|\.{0,2}/(private/)?(tmp|var/tmp|dev/shm)/|~?/\S*/\.)|(^|[\s"';&|(/:=])(curl|wget|nc|ncat|base64|eval|powershell|python[\d.]*|perl|(ba|z|da|k)?sh)\b\s|/dev/tcp/|\x60|\$\(`)
