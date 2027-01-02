package injection

// A web shell is a small program that somebody uploads to a web server, often
// as a "picture", and then calls to run system commands.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// serverScript is a file that a web server runs. Windows also runs names
	// that end in a dot, a space, ";.jpg" or "::$DATA".
	serverScript = regexp.MustCompile(`(?i)(\.(aspx?|ashx|asmx|asa|php[3-8]?|phtml|pht|phar|jspx?|jspf|jsw|jsv|cfm|cfc|cgi|pl|shtml?)|^\.htaccess|^web\.config|^\.user\.ini)([. ]*|;[^/]*|::\$data)$`)
	// scriptInside is shell.php.jpg, which some servers run as PHP.
	scriptInside = regexp.MustCompile(`(?i)\.(php[3-8]?|phtml|phar|aspx?|ashx|jspx?)\.(jpe?g|png|gif|bmp|webp|pdf|txt)$`)
	harmlessKind = regexp.MustCompile(`(?i)^(image/|audio/|video/|application/(pdf|msword|vnd\.)|(jpe?g|png|gif|bmp|webp|tiff?|heic|svg|pdf|docx?|xlsx?|pptx?|image|picture|photo|avatar|document)$)`)
	uploadFolder = regexp.MustCompile(`(?i)/(uploads?|uploaded[_-]?files?|files|user[_-]?(files|uploads|content)|avatars?|attachments?|images?|img|photos?|pictures?|media|profile[_-]?(pics?|pictures?|images?)|wp-content/uploads|tmp|temp)/`)
	// commandField is a parameter that carries a system command, and the
	// commands are those that somebody types first on a strange computer.
	commandField  = regexp.MustCompile(`(?i)^(cmd|command|exec|execute|shell|system|run|c|x|e)$`)
	systemCommand = regexp.MustCompile(`(?i)^\s*((cmd(\.exe)?\s+/[ck]|(/usr)?/bin/(ba)?sh\s+-c)\s+)?"?(whoami|id|uname|ipconfig|ifconfig|ip\s+a(ddr)?|net1?\s+(user|group|localgroup|view|share)|nltest|quser|systeminfo|tasklist|hostname|netstat|pwd|dir|ls|cat\s+[/~.]|type\s+[a-z]:|powershell|pwsh|certutil|bitsadmin|wget|curl)($|[\s;&|"+.])`)
)

type uploadedScript struct {
	at   time.Time
	from string
}

type shellWatch struct {
	scripts *lru.Cache[string, uploadedScript]
	told    *core.ManyWatch
}

func newShellWatch() *shellWatch {
	scripts, _ := lru.New[string, uploadedScript](1024)
	return &shellWatch{scripts: scripts, told: core.NewManyWatch(1, time.Hour, false)}
}

func baseName(path string) string {
	path, _, _ = strings.Cut(path, "?")
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		path = path[i+1:]
	}
	return strings.ToLower(path)
}

func shortDetail(event *core.SecurityEvent, keys ...string) string {
	for _, key := range keys {
		if value := core.DetailText(event, key); value != "" {
			return value[:min(len(value), 500)]
		}
	}
	return ""
}

// checkScriptUpload reports a server script that arrives as a picture or
// document. A developer who deploys a script does not call it one.
func (s *Shield) checkScriptUpload(event *core.SecurityEvent) (reported bool) {
	name := shortDetail(event, "filename", "file_name", "upload_name")
	if decoded, err := url.PathUnescape(name); err == nil {
		name = decoded
	}
	name, _, _ = strings.Cut(name, "\x00") // shell.php%00.jpg is saved as shell.php
	base := baseName(name)
	disguised := false
	for _, key := range []string{"content_type", "mime_type", "declared_format", "declared_type", "file_type"} {
		if harmlessKind.MatchString(shortDetail(event, key)) {
			disguised = true
		}
	}
	folder := shortDetail(event, "upload_path", "destination", "stored_path", "path", "url")
	severity, what := core.SeverityHigh, ""
	switch {
	case serverScript.MatchString(base) && disguised:
		what = "is a program for the web server, sent as a picture or document"
	case serverScript.MatchString(base) && uploadFolder.MatchString("/"+strings.TrimLeft(folder, "/")+"/"):
		what = "is a program for the web server, saved where users put their files"
	case scriptInside.MatchString(base):
		severity, what = core.SeverityMedium, "hides a script ending inside its name"
	default:
		return false
	}
	s.shells.scripts.Add(base, uploadedScript{at: time.Now(), from: core.AddressKey(event.SourceIP)})
	if core.OwnTestRun(event) {
		severity = core.SeverityLow
	}
	s.raiseShell(event, severity, "Server Script Uploaded As A Harmless File",
		fmt.Sprintf("%s uploaded %q, which %s. This is how a web shell gets onto a server. Delete the file and check whether it was opened. MITRE ATT&CK T1505.003.", event.SourceIP, truncate(base, 100), what)+doorAnswer(event),
		"web_shell_upload")
	return true
}

// sentCommand returns the system command that a request carries, or "".
func sentCommand(event *core.SecurityEvent, path string) string {
	_, inPath, _ := strings.Cut(path, "?")
	for _, text := range []string{inPath, shortDetail(event, "query"), shortDetail(event, "query_string"), shortDetail(event, "body")} {
		for pair := range strings.SplitSeq(strings.TrimPrefix(text, "?"), "&") {
			name, value, found := strings.Cut(pair, "=")
			if !found || !commandField.MatchString(name) {
				continue
			}
			if value = normalizeInput(value); systemCommand.MatchString(value) {
				return truncate(value, 80)
			}
		}
	}
	return ""
}

// scriptCall looks for a request that uses a web shell: it sends a system command
// to a script, or calls the script that was just uploaded. It counts nothing.
func (s *Shield) scriptCall(event *core.SecurityEvent) (severity core.Severity, clean, command string, found bool) {
	path := shortDetail(event, "path", "url")
	clean, _, _ = strings.Cut(path, "?")
	if i := strings.Index(clean, "://"); i >= 0 {
		_, rest, _ := strings.Cut(clean[i+3:], "/")
		clean = "/" + rest
	}
	base := baseName(clean)
	if !serverScript.MatchString(base) && !scriptInside.MatchString(base) {
		return 0, "", "", false
	}
	command = sentCommand(event, path)
	inUploads := uploadFolder.MatchString(clean)
	up, uploaded := s.shells.scripts.Get(base)
	uploaded = uploaded && time.Since(up.at) < 24*time.Hour && (inUploads || up.from == core.AddressKey(event.SourceIP))
	if command == "" && !uploaded {
		return 0, "", "", false
	}
	status := core.DetailText(event, "status_code")
	severity = core.SeverityHigh
	switch {
	case strings.HasPrefix(status, "4"):
		severity = core.SeverityMedium // somebody looks for a shell that is not there
	case uploaded || inUploads:
		severity = core.SeverityCritical
	}
	if core.OwnTestRun(event) {
		severity = core.SeverityLow
	}
	return severity, clean, command, true
}

func (s *Shield) checkScriptCall(event *core.SecurityEvent) {
	severity, clean, command, found := s.scriptCall(event)
	if !found {
		return
	}
	if !s.shells.told.Add(severity.String()+" "+core.AddressKey(event.SourceIP)+" "+truncate(clean, 200), "x") {
		return
	}
	// A program that tries a list of names is no use of a shell that is there.
	more := ""
	if severity <= core.SeverityMedium {
		tell, last := s.scans.tell(event, severity.String()+" web shell", clean)
		if !tell {
			return
		}
		if last {
			more = moreAttacksText
		}
	}
	did := "called the script that was uploaded before"
	if command != "" {
		did = fmt.Sprintf("sent the system command %q to a script", command)
	}
	s.raiseShell(event, severity, "Web Shell Used",
		fmt.Sprintf("%s %s at %s. If the server answered, the sender can run programs on it. Take the server off the network, keep the file for the investigation and replace the server's passwords and keys. MITRE ATT&CK T1505.003, T1059.", event.SourceIP, did, truncate(clean, 200))+more+doorAnswer(event),
		"web_shell_command")
}

func (s *Shield) raiseShell(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	s.outcomes.Flag(event, alertType, severity)
	derived := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	derived.SourceIP = event.SourceIP
	derived.RequestID = event.RequestID
	derived.Details["original_event_id"] = event.ID
	if s.bus != nil {
		if err := s.bus.PublishEvent(derived); err != nil {
			s.logger.Error().Err(err).Msg("failed to publish web shell event")
		}
	}
	alert := core.NewAlert(derived, title, description)
	alert.Mitigations = ownAdvice[alertType]
	if s.pipeline != nil {
		s.pipeline.Process(alert)
	}
}
