package runtime

import (
	"regexp"

	"github.com/1sec-project/1sec/internal/core"
)

// attackCommand is a command line that is rare in ordinary work, whichever
// program or script starts it.
type attackCommand struct {
	line      *regexp.Regexp
	except    *regexp.Regexp // harmless parts, taken out before the line is judged
	severity  core.Severity
	title     string
	why       string
	alertType string
}

var attackCommands = []attackCommand{
	{
		line:     regexp.MustCompile(`(?i)\bntdsutil\b.*\b(ifm|create\s+full)\b|\\ntds\.dit\b|\bsekurlsa::|\blsadump::|\bprocdump\S*\s.*\blsass\b|\bminidump\b.*\blsass\b`),
		severity: core.SeverityHigh, title: "Password Store Copied",
		why:       "It copies the place where Windows keeps passwords. Setting up a new domain controller does this too. MITRE ATT&CK T1003.",
		alertType: "credential_store_copy",
	},
	{
		// Shared folders get the group bit (g+s, 2775) in ordinary use, so only the owner bit counts.
		line:     regexp.MustCompile(`(?i)\bchmod\s+(-\S+\s+)*([ua]*\+[rwx]*s[rwx]*|[46][0-7]{3})\s+\S*/(tmp|var/tmp|dev/shm|home)/`),
		severity: core.SeverityCritical, title: "Root Rights Given To A File In An Open Folder",
		why:       "Whoever starts this file afterwards runs it with its owner's rights. MITRE ATT&CK T1548.001.",
		alertType: "setuid_open_folder",
	},
	{
		line: regexp.MustCompile(`(?i)\b(docker|podman|nerdctl)(\.exe)?"?\s.*\b(run|create)\b.*(\s(-v|--volume)[\s=]+["']?/:/|--mount[\s=]\S*\b(source|src)=/,)|\bnsenter\b.*\s(-t|--target)[\s=]*1\b|\bchroot\s+/(host|hostfs|mnt/host)\b`),
		// Monitoring containers read the host's disk without being able to change it.
		except:   regexp.MustCompile(`(?i)(-v|--volume)[\s=]+["']?/:/[^:\s"']*:ro\b\S*|--mount[\s=]\S*\b(source|src)=/,\S*(readonly|ro\b)\S*`),
		severity: core.SeverityHigh, title: "Container Takes Control Of Its Host",
		why:       "The container gets the host's whole disk or processes. MITRE ATT&CK T1611.",
		alertType: "container_host_access",
	},
	{
		line:     hostHook,
		except:   regexp.MustCompile(`\becho\s+(-\S+\s+)*["']?\|\s*(/usr)?/(lib/systemd/systemd-coredump|share/apport/apport|libexec/abrt-hook-ccpp)\b[^>"';|&]*["']?\s*>\s*\S*core_pattern\b`), // crash reporters of the system
		severity: core.SeverityCritical, title: "Container Takes Control Of Its Host",
		why:       "The system starts the program named there with full rights when any program crashes or ends. MITRE ATT&CK T1611.",
		alertType: "container_escape",
	},
	{
		line:     regexp.MustCompile(`(?i)\bosascript\b.*\bdisplay\s+dialog\b.*\bhidden\s+answer\b`),
		severity: core.SeverityHigh, title: "Program Asks For A Password In Its Own Window",
		why:       "macOS never asks this way. Programs that steal passwords do. MITRE ATT&CK T1056.002.",
		alertType: "password_prompt",
	},
	{
		// A hidden field with the word password, however the window is written.
		line:     regexp.MustCompile(`(?i)\bosascript\b.*(\bpass(word|code|phrase)\b.*\bhidden[\s_-]*(answer|input)\b|\bhidden[\s_-]*(answer|input)\b.*\bpass(word|code|phrase)\b)`),
		except:   regexp.MustCompile(`(?i)\bdisplay\s+dialog\b.*\bhidden\s+answer\b`), // the rule above reports these
		severity: core.SeverityHigh, title: "Program Asks For A Password In Its Own Window",
		why:       "macOS never asks this way. Programs that steal passwords do. MITRE ATT&CK T1056.002.",
		alertType: "password_prompt",
	},
	{
		line:     regexp.MustCompile(`(?i)\b(zenity|yad)\b[^\n;|&]*\s(--password\b|--entry\b[^\n;|&]*--hide-text\b[^\n;|&]*pass)|\bkdialog\b[^\n;|&]*\s--password\b`),
		severity: core.SeverityMedium, title: "Script Asks For A Password In Its Own Window",
		why:       "Some scripts do this to run an administrator step. Password thieves do it too. Check which script asked. MITRE ATT&CK T1056.002.",
		alertType: "password_prompt",
	},
	{
		line:     regexp.MustCompile(`(?i)\b(promptforcredential|creduipromptforwindowscredentials\w*|get-credential)\b.*\.getnetworkcredential\(\)\.password\b.*(\bout-file\b|\bset-content\b|\badd-content\b|\binvoke-(webrequest|restmethod)\b|\b(iwr|irm)\b|>>)`),
		severity: core.SeverityHigh, title: "Password Box Whose Answer Is Saved Or Sent",
		why:       "It asks for a password and writes the plain text away. MITRE ATT&CK T1056.002.",
		alertType: "password_prompt",
	},
	{
		line:     regexp.MustCompile(`(?i)\bsecurity\s+(dump-keychain\b[^\n;|&]*\s-\w*d|find-(generic|internet)-password\b[^\n;|&]*(\s-\w*w\w*\b[^\n;|&]*(chrome|brave|microsoft edge|chromium)|(chrome|brave|microsoft edge|chromium)[^\n;|&]*\s-\w*w\w*\b))`),
		severity: core.SeverityHigh, title: "Passwords Read Out Of The Keychain",
		why:       "It prints saved passwords, or the key that opens the browser's passwords. MITRE ATT&CK T1555.001.",
		alertType: "credential_store_copy",
	},
	{
		line:     regexp.MustCompile(`(?i)\b(zip|tar|ditto|7za?|rar|cp|rsync|scp)(\.exe)?"?\s.*(\blogin\.keychain|\bkey4\.db\b|\blogins\.json\b|/Chrome/[^"]*Login Data|/(wallets?|exodus|electrum)\b.*\b(chrome|firefox|keychain)|\b(chrome|firefox|keychain)\b.*/(wallets?|exodus|electrum)\b)`),
		severity: core.SeverityHigh, title: "Saved Passwords Packed Up",
		why:       "It copies the place where a browser or macOS keeps passwords. A full backup does this too. MITRE ATT&CK T1555.",
		alertType: "credential_store_copy",
	},
	{
		line:     regexp.MustCompile(`(?i)\bcurl(\.exe)?"?\s.*(-F|--form|-T|--upload-file|-d|--data\S*)[\s=]*\S*@?\S*(/tmp/|/dev/shm/|/var/tmp/|\\temp\\).*\bhttps?://\d+\.\d+\.\d+\.\d+|\bcurl(\.exe)?"?\s.*\bhttps?://\d+\.\d+\.\d+\.\d+\S*\s.*(-F|--form|-T|--upload-file)[\s=]*\S*(/tmp/|/dev/shm/|/var/tmp/)`),
		except:   regexp.MustCompile(`https?://(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\S*`),
		severity: core.SeverityHigh, title: "File Sent To A Bare Address",
		why:       "A file from an open folder is uploaded to an address without a name. MITRE ATT&CK T1048.",
		alertType: "file_upload_bare_address",
	},
	{
		line:     regexp.MustCompile(`(?i)(--name|runner_name)[\s=]+["']?sha[i1]-?hulud\b`),
		severity: core.SeverityCritical, title: "Known Package Worm On This Computer",
		why:       "The Shai-Hulud worm registers build machines under this name. Take the computer off the network and replace every key it could read. MITRE ATT&CK T1195.002.",
		alertType: "package_worm",
	},
	{
		line:     regexp.MustCompile(`(?i)\btrufflehog\S*\s+filesystem\s+(\S+\s+)*?(/|~/?|/root|/home(/\w+)?|\$HOME|[a-z]:\\?)(\s|$)`),
		severity: core.SeverityHigh, title: "Whole Disk Searched For Keys",
		why:       "Security teams search projects with this tool. Package worms search the whole disk with it. MITRE ATT&CK T1552.001.",
		alertType: "credential_store_copy",
	},
}

// hostHook matches a write to a setting that makes the host start a program.
var hostHook = regexp.MustCompile(`>\s*["']?\S*/(proc/sys/kernel/core_pattern|sys/kernel/uevent_helper|release_agent)\b`)

func (c attackCommand) in(line string) bool {
	if c.except != nil {
		line = c.except.ReplaceAllString(line, " ")
	}
	return c.line.MatchString(line)
}
