package runtime

import (
	"path"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// attackCommand is a command line that is rare in ordinary work, whichever
// program or script starts it.
type attackCommand struct {
	line      *regexp.Regexp
	except    *regexp.Regexp // harmless parts, taken out before the line is judged
	building  *regexp.Regexp // also harmless when a program that builds packages asks for it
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
		line: regexp.MustCompile(`(?i)(\bchmod\s+(-\S+\s+)*(([ugoa]*[-+=][rwxst]*,)*[ua]*[+=][rwx]*s[rwx]*(,\S+)?|0*[4-7][0-7]{3})\s+(--\s+)?|\binstall\s([^\n;|&]*\s)?(-m|--mode)[\s=]*(0*[4-7][0-7]{3}|[ua]*[+=][rwx]*s[rwx]*)\s([^\n;|&]*\s)?)["']?(/+(private/+|proc/\w+/(root|cwd)/+|\./+|[\w.-]+/+\.\./+)*|(\.{1,2}/+)*\.\./+)((var|usr)/+)?(tmp|dev/+shm)/`),
		// Electron asks for the first. Packages are put together below a folder
		// that looks like the whole system.
		except:   regexp.MustCompile(`\S*/electron/dist/chrome-sandbox["']?\s*$`),
		building: regexp.MustCompile(`/+(var/+)?tmp/[\w./-]+/usr/(local/)?(s?bin|lib\w*)/\S+`),
		severity: core.SeverityCritical, title: "Root Rights Given To A File In An Open Folder",
		why:       "Whoever starts this file afterwards runs it with its owner's rights. MITRE ATT&CK T1548.001.",
		alertType: "setuid_open_folder",
	},
	{
		line:     regexp.MustCompile(`(?i)\bchmod\s+(-\S+\s+)*([ua]*[+=][rwx]*s[rwx]*|0*[4-7][0-7]{3})\s+(--\s+)?["']?(/home/|\S*/tmp/\S+/usr/)|\binstall\s([^\n;|&]*\s)?(-m|--mode)[\s=]*(0*[4-7][0-7]{3}|[ua]*[+=][rwx]*s[rwx]*)\s([^\n;|&]*\s)?["']?/\S*tmp/\S+/usr/`),
		except:   regexp.MustCompile(`\S*/electron/dist/chrome-sandbox["']?\s*$`),
		severity: core.SeverityMedium, title: "Root Rights Given To A File In A Home Or Build Folder",
		why:       "Whoever starts this file afterwards runs it with its owner's rights. Building a package or a system image does this too. MITRE ATT&CK T1548.001.",
		alertType: "setuid_open_folder",
	},
	{
		line: regexp.MustCompile(`(?i)\b(docker|podman|nerdctl)(\.exe)?"?\s.*\b(run|create)\b.*(\s(-v|--volume)[\s=]*["']?/:/|--mount[\s=]\S*\b(source|src)=/(,|\s|["']|$)|\s--privileged\b.*\s--pid[\s=]host\b|\s--pid[\s=]host\b.*\s--privileged\b)|\bnsenter\b.*\s(-t|--target)[\s=]*1\b|\bchroot\s+/(host|hostfs|mnt/host)\b`),
		// Monitoring containers read the host's disk without being able to change it.
		except:   regexp.MustCompile(`(?i)(-v|--volume)[\s=]*["']?/:/[^:\s"']*:ro\b\S*|--mount[\s=]\S*\b(source|src)=/,\S*(readonly|ro\b)\S*|--mount[\s=]\S*\b(readonly|ro),\S*(source|src)=/(\s|$)`),
		severity: core.SeverityHigh, title: "Container Takes Control Of Its Host",
		why:       "The container gets the host's whole disk or processes. MITRE ATT&CK T1611.",
		alertType: "container_host_access",
	},
	{
		line:     hostHook,
		except:   regexp.MustCompile(`\becho\s+(-\S+\s+)*["']?\|\s*(/usr)?/(bin/(false|true)|lib/systemd/systemd-coredump|share/apport/apport|libexec/abrt-hook-ccpp)\b[^>"';|&]*["']?\s*>\s*\S*core_pattern\b`), // crash reporters of the system, and no crash files at all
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
		line:     regexp.MustCompile(`(?i)\bcurl(\.exe)?"?\s(.*\s)?((?-i:-\w*[FTd])|--form|--upload-file|--data\S*)[\s=]*\S*@?\S*(/tmp/|/dev/shm/|/var/tmp/|\\temp\\).*\bhttps?://\d+\.\d+\.\d+\.\d+|\bcurl(\.exe)?"?\s.*\bhttps?://\d+\.\d+\.\d+\.\d+\S*\s(.*\s)?((?-i:-\w*[FT])|--form|--upload-file)[\s=]*\S*(/tmp/|/dev/shm/|/var/tmp/)`),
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
	{
		line:     regexp.MustCompile(`(?i)\b[ef]?grep\s[^\n;|&]*\bbegin\s+((rsa|dsa|ec|openssh|encrypted)\s+)?private\b|\bfind\s[^\n;|&]*\bid_(rsa|dsa|ecdsa|ed25519)\b`),
		severity: core.SeverityMedium, title: "Disk Searched For Private Keys",
		why:       "Checks before a commit search a project this way. Attackers search the whole disk. MITRE ATT&CK T1552.004.",
		alertType: "credential_search",
	},
	{
		line:     regexp.MustCompile(`(?i)\b[ef]?grep\s([^\n;|&]*\s)?(-\w*r\w*|--recursive)\s[^\n;|&]*(aws_?(access_?key_?id|secret_?access_?key|session_?token)|\baccesskeyid|\bsecretaccesskey)|\bfind\s[^\n;|&]*\.aws/credentials\b`),
		severity: core.SeverityMedium, title: "Disk Searched For Cloud Keys",
		why:       "It looks for the keys of a cloud account. MITRE ATT&CK T1552.001.",
		alertType: "credential_search",
	},
	{
		line:     regexp.MustCompile(`^(\S*/)?shred\s[^\n;|&]*\S*/|[;|&]\s*(sudo\s+)?(\S*/)?shred\s[^\n;|&]*/`),
		severity: core.SeverityMedium, title: "Data Wiped For Good",
		why:       "It overwrites the data so that nobody can recover it. Check that somebody meant to. MITRE ATT&CK T1485, T1070.004.",
		alertType: "data_wiped",
	},
	{
		line:     regexp.MustCompile(`\bhistory\s+-c\b|\bHIST(FILE)?SIZE=0\b|\bHISTFILE=/dev/null\b|\bunset\s+HISTFILE\b|(\b(rm|shred|truncate|ln)\s[^\n;|&]*|>\s*)\S*\.(ba|z|a)?sh_history\b|(\b(rm|shred|truncate|ln)\s[^\n;|&]*|>\s*)\S*\.zhistory\b`),
		severity: core.SeverityMedium, title: "List Of Typed Commands Erased",
		why:       "Attackers do this to hide what they typed. Scripts that prepare a new server image do it too. MITRE ATT&CK T1070.003.",
		alertType: "protection_disabled",
	},
	{
		line:     regexp.MustCompile(`\bip6?tables(-legacy|-nft)?\s+((-w(\s+\d+)?|(-t|--table)[\s=]*filter)\s+)*(-F|--flush)(\s+INPUT)?\s*($|[;|&'"])|\bip6?tables(-legacy|-nft)?\s+((-w(\s+\d+)?|(-t|--table)[\s=]*filter)\s+)*(-P|--policy)\s+INPUT\s+ACCEPT\b|\bnft\s+flush\s+ruleset\b|\bufw\s+(--force\s+)?(disable|reset)\b|\bsystemctl\s+([^\n;|&]*\s)?((stop|disable|mask)\s+([^\n;|&]*\s)?|kill\s+((-s|--signal)[\s=]*(SIG)?(9|15|KILL|TERM)\s+)?)(firewalld|ufw|nftables|iptables)\b|(\bservice\s+|/etc/init\.d/)(firewalld|ufw|nftables|ip6?tables)\s+stop\b`),
		severity: core.SeverityMedium, title: "Firewall Switched Off",
		why:       "Afterwards other computers can reach every open port. Administrators do this while they repair a connection. MITRE ATT&CK T1686.",
		alertType: "protection_disabled",
	},
	{
		line:     regexp.MustCompile(`\bsystemctl\s+([^\n;|&]*\s)?((stop|disable|mask)\s+([^\n;|&]*\s)?|kill\s+((-s|--signal)[\s=]*(SIG)?(9|15|KILL|TERM)\s+)?)(r?syslog|syslog-ng|systemd-journald)\b|(\bservice\s+|/etc/init\.d/)(auditd|r?syslog|syslog-ng|falco|wazuh-agent)\s+stop\b|\b(pkill|killall)\s+(-(9|15|KILL|TERM|SIGKILL|SIGTERM|f|x|e)\s+)*(auditd|rsyslogd?|syslog-ng|falco|wazuh\S*|osqueryd|1sec)\b|\bauditctl\s+-D\b|\bStorage=none\b.*\bjournald\b`),
		severity: core.SeverityMedium, title: "System Log Switched Off",
		why:       "What happens next is not written down. MITRE ATT&CK T1685.004, T1685.",
		alertType: "protection_disabled",
	},
	{
		line:     regexp.MustCompile(`(\b(rm|unlink|shred|truncate)\s([^\n;|&]*\s)?|\bdd\s[^\n;|&]*\bof=|\bcp\s+/dev/null\s+|(^|[^>])>\s*)["']?/var/log/(messages|secure|auth\.log|syslog|kern\.log|wtmp|btmp|lastlog|audit(/audit\.log)?|journal|\*)/?["']?(\s|$|[;|&])|\brm\s+(-\S+\s+)+["']?/var/log/?["']?(\s|$|[;|&])`),
		severity: core.SeverityMedium, title: "System Log Erased",
		why:       "Attackers do this to hide what they did. Scripts that prepare a new server image do it too. MITRE ATT&CK T1685.006.",
		alertType: "protection_disabled",
	},
	{
		line:     regexp.MustCompile(`\bbase(64|32)\s+([^\n;|&]*\s)?(-\w*[dD]\w*|--decode)\b[^\n;&]*\|\s*(sudo\s+)?(/bin/|/usr/bin/)?((ba|z|da|k)?sh|python[\d.]*|perl)\b\s*($|[-;|&'"])|\b(python|perl|ruby|php)[\d.]*\s+(-\S+\s+)*-\w*[cer]\b.*\b(exec|eval|system|Popen|run|call)\b.*\b(b(ase)?64_?decode|decode64|b32decode|decode_base64)\b|\b(python|perl|ruby|php)[\d.]*\s+(-\S+\s+)*-\w*[cer]\b.*\b(b(ase)?64_?decode|decode64|b32decode|decode_base64)\b.*\b(exec|eval|system|Popen|check_output|os\.popen)\s*\(`),
		severity: core.SeverityMedium, title: "Hidden Program Text Was Run",
		why:       "Text is unpacked and run at once, so nobody can read what it does first. Some installers do this too. MITRE ATT&CK T1140, T1027.",
		alertType: "hidden_code",
	},
	{
		line:     regexp.MustCompile(`\bcrontab\s+(-u\s*\S+\s+)?["']?/(tmp|var/tmp|dev/shm)/`),
		severity: core.SeverityMedium, title: "Planned Tasks Loaded From An Open Folder",
		why:       "Every user can write to that folder. The tasks then start by themselves. MITRE ATT&CK T1053.003.",
		alertType: "persistence_created",
	},
	{
		line:     regexp.MustCompile(`\b(useradd|usermod|adduser)\s([^\n;|&]*\s)?(-\w*u|--uid)[\s=]*0+(\s|$)|\b(echo|printf)\b[^\n;|&]*[^\s:"']+:[^:\s]*:0+:\d*:[^\n;|&]*>>\s*["']?/etc/passwd\b`),
		severity: core.SeverityHigh, title: "Second Root Account",
		why:       "An account with number 0 has all rights of root under another name. MITRE ATT&CK T1136.001, T1098.",
		alertType: "account_weakened",
	},
	{
		line:     regexp.MustCompile(`\b(usermod|chsh)\s[^\n;|&]*(-s|--shell)[\s=]*\S*/(ba|z|da|k|c|tc|fi)?sh\b[^\n;|&]*\s(nobody|daemon|bin|sys|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|sshd|ftp|apache|nginx|mysql|redis)(\s|$)|\b(usermod|chsh)\s([^\n;|&]*\s)?(nobody|daemon|bin|sys|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|sshd|ftp|apache|nginx|mysql|redis)\s+(-s|--shell)[\s=]*\S*/(ba|z|da|k|c|tc|fi)?sh\b`),
		severity: core.SeverityMedium, title: "System Account Can Now Sign In",
		why:       "Such an account belongs to a program and needs no command line. MITRE ATT&CK T1098, T1078.003.",
		alertType: "account_weakened",
	},
	{
		line:     regexp.MustCompile(`\bfind\s+(-\S\s+)*(/|~/?|/root/?|/home/?|\$HOME/?)\s[^\n;|&]*-(i?name|i?wholename|i?path)\s+["']?\S*(\.(netrc|pgpass|my\.cnf|mongorc\.js|git-credentials|npmrc|pypirc|travis\.yml|env|ovpn|kdbx|gnupg|bash_history|history)\b|known_hosts\b|\.kube/config\b|\.docker/config\.json\b|wp-config\.php\b|application_default_credentials)`),
		severity: core.SeverityMedium, title: "Disk Searched For Saved Passwords",
		why:       "It looks through every folder for files that hold passwords or keys. MITRE ATT&CK T1552.001.",
		alertType: "credential_search",
	},
	{
		line:     regexp.MustCompile(`\b(cp|mv|rsync|scp)\s[^\n;|&]*/\.(gnupg|ssh|aws|kube|azure)\b[^\n;|&]*\s["']?/(tmp|var/tmp|dev/shm)/`),
		severity: core.SeverityMedium, title: "Keys Copied To An Open Folder",
		why:       "Every user can read that folder. MITRE ATT&CK T1552.004, T1074.001.",
		alertType: "credential_store_copy",
	},
	{
		line:     regexp.MustCompile(`\bfind\s+(-\S\s+)*/\S*\s[^\n;|&]*-perm\s+[-/]?(\S*[ug]\+?=?s\b|0?[246]000\b)|\bgetcap\s+(-\S+\s+)*-\w*r\w*\s+/\s*($|\d?>)`),
		severity: core.SeverityLow, title: "Search For Programs That Run As Root",
		why:       "Attackers look for such programs to gain more rights. Security checks do it too. MITRE ATT&CK T1548.001.",
		alertType: "credential_search",
	},
	{
		line:     regexp.MustCompile(`\b(insmod|modprobe)\s+(-\S+\s+)*["']?/(tmp|var/tmp|dev/shm|home/[^/\s]+/(Downloads|\.\w+))/`),
		severity: core.SeverityHigh, title: "Kernel Module From An Open Folder",
		why:       "A kernel module can do and hide anything on this computer. MITRE ATT&CK T1547.006, T1014.",
		alertType: "kernel_module_open_folder",
	},
	{
		line:     regexp.MustCompile(`\bchattr\s+(-R\s+)?-\w*i\w*\s+(\S+\s+)*/etc/(passwd|g?shadow|sudoers|ld\.so\.preload)\b`),
		severity: core.SeverityMedium, title: "Lock On A Password File Removed",
		why:       "Somebody had locked this file against changes. MITRE ATT&CK T1222.002.",
		alertType: "account_weakened",
	},
	{
		line:     regexp.MustCompile(`\b(dig|nslookup|host)\s[^\n;|&]*\b[A-Za-z0-9+/]{12,}={1,2}\.[A-Za-z0-9-]+\.`),
		severity: core.SeverityMedium, title: "Data Hidden In A Name Lookup",
		why:       "The name holds packed text, which no real computer name does. MITRE ATT&CK T1048.003, T1071.004.",
		alertType: "dns_tunnel_command",
	},
	{
		line:     regexp.MustCompile(`\bln\s+(-[a-rt-z]+\s+)*/etc/(g?shadow|sudoers|pam\.conf|security/pwquality\.conf)\s`),
		severity: core.SeverityHigh, title: "Second Name For A Password File",
		why:       "The file can then be reached under another name that nobody watches. MITRE ATT&CK T1003.008.",
		alertType: "sensitive_file_link",
	},
	{
		line:     regexp.MustCompile(`\bln\s+(-[a-zA-Z]+\s+)*-[a-zA-Z]*s[a-zA-Z]*\s+(-\S+\s+)*/((etc|root)/?)?\s+\S`),
		severity: core.SeverityMedium, title: "Link To A Protected Folder",
		why:       "A program with more rights that follows the link can be led to files it should not touch. MITRE ATT&CK T1547.",
		alertType: "sensitive_file_link",
	},
	{
		line:     regexp.MustCompile(`^(\S*/)?ssh\s([^\n;|&]*\s)?(-p\s*|-o\s*Port=)(53|80|88|443|4444|8080|8443)\b`),
		except:   regexp.MustCompile(`.*\b(ssh\.github\.com|altssh\.(gitlab\.com|bitbucket\.org))\b.*`),
		severity: core.SeverityLow, title: "Remote Sign-In Over A Port Of Another Service",
		why:       "Some companies do this to get through a firewall. Attackers do it to look like web traffic. MITRE ATT&CK T1571.",
		alertType: "unusual_remote_port",
	},
}

var detour = regexp.MustCompile(`/[^\s"';|&<>]*/\.\.(/[^\s"';|&<>]*)?`)

// plainPaths writes /a/../b as /b.
func plainPaths(line string) string {
	if !strings.Contains(line, "/..") {
		return line
	}
	return detour.ReplaceAllStringFunc(line, path.Clean)
}

// hostHook matches a write to a setting that makes the host start a program.
// For crashes that needs a "|"; without one the setting only names the crash files.
var hostHook = regexp.MustCompile(`>\s*["']?\S*/(sys/kernel/uevent_helper|release_agent)\b|\|[^>\n]*>\s*["']?\S*/proc/sys/kernel/core_pattern\b`)

// packageBuilder matches the programs that put packages and system images together.
var packageBuilder = regexp.MustCompile(`^(fakeroot\S*|faked\S*|dpkg\S*|debuild|dh_\w+|rpm|rpmbuild|make|gmake|ninja|cmake|meson|makepkg|abuild|ebuild\S*|emerge|bitbake|buildah|buildkitd?|mkosi|debootstrap|packer|nix\S*|snapcraft|flatpak-builder)$`)

func (c attackCommand) in(line, parent string) bool {
	if c.except != nil {
		line = c.except.ReplaceAllString(line, " ")
	}
	if c.building != nil && !strings.Contains(line, "..") && packageBuilder.MatchString(programName(parent)) {
		line = c.building.ReplaceAllString(line, " ")
	}
	return c.line.MatchString(line)
}
