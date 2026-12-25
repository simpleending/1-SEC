package ransomware

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	makesCopy   = regexp.MustCompile(`(?i)^\s*(create|add|take|made?)([\W_]?(a[\W_])?(snapshot|shadow([\W_]?copy)?))?\s*$`)
	removes     = regexp.MustCompile(`(?i)delete|remove|resize|destroy|purge|wipe`)
	allCopies   = regexp.MustCompile(`(?i)(^|[\W_])(all|every\w*)([\W_]|$)`)
	looseSource = regexp.MustCompile(`(?i)[\\/](users|temp|tmp|programdata|perflogs|appdata|downloads)[\\/]`)
)

// copyUpkeep handles the two things a backup program reports about shadow copies
// that are not an attack: it made one, or it removed an old one by schedule.
func (i *Interceptor) copyUpkeep(event *core.SecurityEvent) bool {
	action, method := getStringDetail(event, "action"), getStringDetail(event, "method")
	if getStringDetail(event, "command_line") != "" {
		return false // the command says what happened, so judge it as reported
	}
	if event.Type == "vss_manipulation" && makesCopy.MatchString(action) && !removes.MatchString(method) {
		return true
	}
	process := getStringDetail(event, "process_name")
	where := process + " " + getStringDetail(event, "process_path") + " " + getStringDetail(event, "executable_path")
	// Both the program and what it says it does must fit. A program of that name
	// in a folder anybody can write to is not the backup program.
	if process == "" || !backupRetention(process, action, method) || allCopies.MatchString(action) || looseSource.MatchString(where) {
		return false
	}
	i.raiseAlert(event, core.SeverityLow,
		"Old Backups Removed",
		fmt.Sprintf("%s removed old shadow copies (%s). Check that newer ones exist.", process, action),
		"backup_retention")
	return true
}

// shellPrompt is how the shell log of a virtual machine host writes each command.
var shellPrompt = regexp.MustCompile(`^(?:\S{0,80}shell(?:\[\d+\])?:\s*)?\[[\w.@\\$-]{1,64}\]:\s+`)

var hidesTraces = regexp.MustCompile(`\besxcli\s+(system\s+syslog\s+config\s+set\b.*--loghost[\s=]+(''|none)|network\s+firewall\s+set\b.*(--enabled|-e)[\s=]+(false|0)\b)`)

// checkShellLine judges a command that a virtual machine host sent as a syslog
// line. Such a line carries no command field, only its text.
func (i *Interceptor) checkShellLine(event *core.SecurityEvent) {
	if getStringDetail(event, "command_line") != "" {
		return // judged as a program start
	}
	text, _ := core.ScanText(event.Summary, core.ShortText)
	if !strings.Contains(text, "esxcli") && !strings.Contains(text, "vim-cmd") {
		return
	}
	if m := shellPrompt.FindString(text); m != "" {
		text = text[len(m):]
	} else if getStringDetail(event, "syslog_app") != "shell" {
		return // a sentence that mentions the tool is not a command
	}
	line := plainCommand(text)
	switch {
	case unsignedAllowed.MatchString(line):
		i.reportUnsigned(event)
	case i.checkHypervisorCommand(event, line):
	case hidesTraces.MatchString(line):
		i.raiseAlert(event, core.SeverityHigh,
			"ESXi Configuration Tampering",
			fmt.Sprintf("A command on %s switched off the firewall or the remote log: %s. Attackers do this before they encrypt. MITRE ATT&CK T1562.", realHost(event), truncateShell(line)),
			"esxi_config_tamper")
	}
}

func truncateShell(s string) string { return s[:min(len(s), 200)] }

var (
	rotationTools = regexp.MustCompile(`^(logrotate|gzip|pigz|bzip2|xz|zstd|savelog|newsyslog)$`)
	compressedLog = regexp.MustCompile(`\.(gz|bz2|xz|zst|lz4)$`)
)

// logRotation is true for a rotation tool that compresses or renames a log
// under /var/log, where only an administrator writes. A file there with another
// ending, or another program, is judged like any other file.
func logRotation(event *core.SecurityEvent, from, to string) bool {
	for _, p := range []string{from, to} {
		if !strings.HasPrefix(p, "/var/log/") || strings.Contains(p, "..") {
			return false
		}
	}
	if !compressedLog.MatchString(strings.ToLower(to)) {
		return false
	}
	name := getStringDetail(event, "process_name")
	return rotationTools.MatchString(name[strings.LastIndexByte(name, '/')+1:])
}
