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
	loadPath        = regexp.MustCompile(`(?i)\b(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|PYTHONPATH)=("[^"]*"|'[^']*'|[^\s;|&]*)`)
	belowOpenFolder = regexp.MustCompile(`(?i)(^|[\s"'=/])(tmp|var/tmp|usr/tmp|dev/shm)/`)
	writableByAll   = regexp.MustCompile(`(?i)^(/private)?/(tmp|var/tmp|dev/shm)(/|$)|[\\/]appdata[\\/]local[\\/]temp([\\/]|$)|^[a-z]:[\\/]windows[\\/]temp([\\/]|$)`)
	// A name without a folder is found in the system folders. The variables
	// stand for what was set before, or for folders of the program itself.
	builtFolder = regexp.MustCompile(`^/(usr|lib\d*|opt|snap|nix|app|system|library)(/|$)|^[^/\\$]+$|^\$\{?(ld_\w+|pythonpath|dyld_\w+|snap\w*|appdir|origin|lib)\b`)
)

// gradeLoadPath judges which folders a command adds to the places where
// programs look for code. A forced library is worse than one more folder.
func gradeLoadPath(line string) core.Severity {
	worst, added := core.SeverityInfo, ""
	for _, m := range loadPath.FindAllStringSubmatch(line, -1) {
		if place := strings.Trim(m[2], `"'`); strings.EqualFold(m[1], "LD_LIBRARY_PATH") && !builtFolder.MatchString(strings.ToLower(place)) {
			added = place
		}
	}
	for _, m := range loadPath.FindAllStringSubmatch(line, -1) {
		forced := strings.Contains(strings.ToUpper(m[1]), "PRELOAD") || strings.Contains(strings.ToUpper(m[1]), "AUDIT") || strings.Contains(strings.ToUpper(m[1]), "INSERT")
		for _, place := range strings.FieldsFunc(strings.Trim(m[2], `"'`), func(r rune) bool { return r == ':' || r == ';' || r == ' ' }) {
			if strings.HasPrefix(place, "/") {
				place = path.Clean(place)
			}
			// A variable with "/../" behind it, and a bare name when another
			// folder is looked at first, can be anywhere.
			known := builtFolder.MatchString(strings.ToLower(place)) && !strings.Contains(place, "..") && (added == "" || strings.ContainsAny(place, `/\$`))
			grade := core.SeverityInfo
			switch open := writableByAll.MatchString(place) || strings.Contains(place, "..") && belowOpenFolder.MatchString(place); {
			case open && forced:
				grade = core.SeverityHigh
			case open || forced && !known:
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
	relayLocal    = regexp.MustCompile(`\s(localhost|127\.\d+\.\d+\.\d+|::1)\s|\s-\w*U\w*\s|(?i:\s(unix(-(connect|client))?:\S+|/(var/)?run/\S+))|(?i:\s(tcp[46]?|udp[46]?|openssl)(-connect)?:(localhost|127\.|\[::1\]))`)
	sshProxy      = regexp.MustCompile(`\s-\w*x\s*\S+:\d+\s`)
	longNumber    = regexp.MustCompile(`^(0x[\da-fA-F]+|\d{8,10})$`) // an address written as one number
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
	// The address of a page or a film is their ordinary work, unless it is one
	// without a name, such as the key store of a cloud.
	pageAddress = regexp.MustCompile(`(?i)\bhttps?://([a-z\d-]+\.)+[a-z]{2,}(:\d+)?([/?#][^\s"']*)?`)
	pageHost    = regexp.MustCompile(`(?i)^https?://([^/?#:]+)`)
	loadsPages  = regexp.MustCompile(`\b(wkhtmltopdf|wkhtmltoimage|ffmpeg|ffprobe)\s`)
	helperTrick = regexp.MustCompile(`(?i)%pipe%|\b(ephemeral|msl|text|url|https?|vid):|\b(label|caption):["']?@|@/|-dNOSAFER|--exec|\.(php\d?|phtml|phar|jspx?|aspx?|cgi|pl|py|sh|htaccess)\b`)
	// Websites ask for their version or run their own jobs, and a database
	// copies itself to another server.
	siteJob  = regexp.MustCompile(`^(\S*/)?(ba|da|z|k)?sh\s+-c\s+["']?(git\s+(rev-parse|describe|log|status|show|branch|tag)\b|((/usr|/opt)/\S+/)?php[\d.]*\s+(\S*/)?artisan\s+(schedule|queue|cache|config|route|view):|(/usr/(local/)?bin/)?wsrep_sst_\w+\b)[^;|&\x60$<>\n]*$`)
	jobTrick = regexp.MustCompile(`(?i)\s-o\b|--(output|ext-diff|exec|textconv)|\.\./`)
	ownPage  = regexp.MustCompile(`^(\S*/)?(perl|python[\d.]*|ruby|(ba|da)?sh)\s+(-\w+\s+)?/usr/(lib|share|local)/\S*cgi\S*$`)
)

// gradeSuspicious says how serious a listed program or parent is in this use.
func gradeSuspicious(name, line, parent string) core.Severity {
	name = programName(name)
	shell := slices.Contains(shellNames, name)
	switch {
	case shell && mailProgram.MatchString(line):
		return core.SeverityInfo
	case shell && siteHelper.MatchString(line) && !helperTrick.MatchString(withoutPages(line)),
		shell && siteJob.MatchString(line) && !jobTrick.MatchString(line) && !belowOpenFolder.MatchString(line),
		ownPage.MatchString(line) && !strings.Contains(line, ".."):
		return core.SeverityLow
	case !slices.Contains(relayPrograms, name) || line == "" || relayServes.MatchString(line):
		return core.SeverityHigh
	}
	local := relayLocal.MatchString(line + " ")
	switch outside := namesOutsider(line); {
	case outside && local:
		return core.SeverityHigh // somebody outside gets a service of this computer
	case outside && !(programName(parent) == "ssh" && sshProxy.MatchString(line)):
		return core.SeverityMedium
	case local || outside:
		return core.SeverityInfo
	}
	return core.SeverityLow
}

// withoutPages leaves out the addresses of pages and films for programs whose
// work it is to load them. A name of the own network stays.
func withoutPages(line string) string {
	if !loadsPages.MatchString(line) {
		return line
	}
	return pageAddress.ReplaceAllStringFunc(line, func(address string) string {
		if privateName.MatchString(pageHost.FindStringSubmatch(address)[1]) {
			return address
		}
		return " "
	})
}

// namesOutsider reports an address or a name in the internet.
func namesOutsider(line string) bool {
	public := func(word string) bool {
		addr, err := netip.ParseAddr(strings.Trim(word, "[]"))
		return err == nil && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() || longNumber.MatchString(word)
	}
	for _, word := range strings.Fields(line) {
		if begin, end := strings.Index(word, "["), strings.Index(word, "]"); public(word) || begin >= 0 && end > begin && public(word[begin:end+1]) {
			return true
		}
		if strings.Contains(word, "/") {
			continue // the path of a file
		}
		for _, part := range strings.FieldsFunc(word, func(r rune) bool { return r == ':' || r == ',' }) {
			if public(part) || publicName.MatchString(part) && !privateName.MatchString(part) {
				return true
			}
		}
	}
	return false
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
