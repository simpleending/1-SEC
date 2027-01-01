package hostcheck

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var macChecks = []check{
	{"disk-encryption", "FileVault encrypts the disk", "Turn on FileVault in System Settings, Privacy & Security.",
		says([]string{"/usr/bin/fdesetup"}, []string{"status"}, "FileVault is On", "FileVault is Off")},
	{"gatekeeper", "Gatekeeper checks downloaded programs", "Turn Gatekeeper on with: sudo spctl --master-enable.",
		says([]string{"/usr/sbin/spctl"}, []string{"--status"}, "assessments enabled", "assessments disabled")},
	{"firewall", "The application firewall is on", "Turn on the firewall in System Settings, Network.",
		says([]string{socketFilter}, []string{"--getglobalstate"}, "Firewall is enabled", "Firewall is disabled")},
	{"firewall-stealth", "The firewall does not answer probes", "Turn on stealth mode in the firewall options.", macStealth},
	{"system-integrity", "System Integrity Protection is on", "Start in macOS Recovery and run: csrutil enable.",
		says([]string{"/usr/bin/csrutil"}, []string{"status"}, "Protection status: enabled.", "Protection status: disabled.")},
	{"sealed-system", "The system volume is sealed", "Start in macOS Recovery and run: csrutil authenticated-root enable.",
		says([]string{"/usr/bin/csrutil"}, []string{"authenticated-root", "status"}, "Authenticated Root status: enabled", "Authenticated Root status: disabled")},
	{"auto-updates", "macOS looks for updates by itself", "Turn on the automatic update check in System Settings, Software Update.",
		macSetting("com.apple.SoftwareUpdate", "AutomaticCheckEnabled", "1")},
	{"update-download", "Updates download by themselves", "Turn on downloading of new updates in Software Update.",
		macSetting("com.apple.SoftwareUpdate", "AutomaticDownload", "1")},
	{"security-updates", "Security responses and system files install by themselves", "Turn on installing of security responses and system files in Software Update.", macSecurityUpdates},
	{"os-updates", "macOS updates install by themselves", "Turn on installing of macOS updates in Software Update.",
		macSetting("com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates", "1")},
	{"app-updates", "App Store apps update by themselves", "Turn on installing of application updates in Software Update.",
		macSetting("com.apple.commerce", "AutoUpdate", "1")},
	{"remote-login", "Remote login (SSH) is off", "Turn off Remote Login in System Settings, General, Sharing, unless you need it.",
		macService("com.openssh.sshd", "Remote Login")},
	{"screen-sharing", "Screen sharing is off", "Turn off Screen Sharing in System Settings, General, Sharing.",
		macService("com.apple.screensharing", "Screen Sharing")},
	{"file-sharing", "File sharing is off", "Turn off File Sharing in System Settings, General, Sharing.",
		macService("com.apple.smbd", "File Sharing")},
	{"remote-events", "Remote Apple events are off", "Turn off Remote Apple Events in System Settings, General, Sharing.",
		macService("com.apple.AEServer", "Remote Apple Events")},
	{"guest-account", "The guest account is off", "Turn off the Guest User in System Settings, Users & Groups.",
		macSetting("com.apple.loginwindow", "GuestEnabled", "0")},
	{"smb-guest", "Guests cannot open shared folders", "Turn off guest access to shared folders in System Settings.",
		macSetting("SystemConfiguration/com.apple.smb.server", "AllowGuestAccess", "0")},
	{"auto-login", "Nobody is signed in without a password at start", "Turn off automatic login in System Settings, Users & Groups.", macAutoLogin},
	{"screen-lock", "The screen locks soon after sleep", "Require a password at most 5 minutes after sleep or screen saver (Lock Screen settings).", macScreenLock},
	{"root-accounts", "Only root has user ID 0", "Give the other accounts their own user ID, or remove them.", macRootAccounts},
	passwdCheck,
	sudoersCheck,
	nopasswdCheck,
	pathCheck,
	sshRootCheck,
	sshPasswordCheck,
	sshEmptyCheck,
	sshOldCheck,
	sshQuantumCheck,
}

const socketFilter = "/usr/libexec/ApplicationFirewall/socketfilterfw"

// says reads a tool that answers in a fixed sentence. Any other answer is unknown.
func says(program, args []string, good, bad string) func(*host) outcome {
	return func(h *host) outcome {
		out, _, err := h.run(program, args...)
		switch {
		case err != nil:
			return unknown("%v", err)
		case strings.Contains(out, bad):
			return fail("%s", bad)
		case strings.Contains(out, good):
			return pass("%s", good)
		}
		return unknown("unexpected answer: %s", out)
	}
}

func macStealth(h *host) outcome {
	out, _, err := h.run([]string{socketFilter}, "--getstealthmode")
	if err != nil {
		return unknown("%v", err)
	}
	// Newer systems say "is on", older ones "enabled".
	switch low := strings.ToLower(out); {
	case strings.Contains(low, "stealth") && (strings.Contains(low, "is off") || strings.Contains(low, "disabled")):
		return fail("stealth mode is off")
	case strings.Contains(low, "stealth") && (strings.Contains(low, "is on") || strings.Contains(low, "enabled")):
		return pass("stealth mode is on")
	}
	return unknown("unexpected answer: %s", out)
}

// preference reads one key. A management profile wins over the local value.
func (h *host) preference(domain, key string) (string, bool, error) {
	for _, dir := range []string{"/Library/Managed Preferences/", "/Library/Preferences/"} {
		out, exit, err := h.run([]string{"/usr/bin/defaults"}, "read", dir+domain, key)
		switch {
		case err != nil:
			return "", false, err
		case exit == 0:
			return strings.TrimSpace(out), true, nil
		case !strings.Contains(out, "does not exist"):
			return "", false, errors.New("defaults could not read " + domain)
		}
	}
	return "", false, nil
}

func macSetting(domain, key, good string) func(*host) outcome {
	return func(h *host) outcome {
		value, set, err := h.preference(domain, key)
		switch {
		case err != nil:
			return unknown("%v", err)
		case !set:
			return unknown("%s is not stored here, so the system default applies and cannot be read", key)
		case value != good:
			return fail("%s is %s", key, value)
		}
		return pass("%s is %s", key, value)
	}
}

func macSecurityUpdates(h *host) outcome {
	first := macSetting("com.apple.SoftwareUpdate", "CriticalUpdateInstall", "1")(h)
	second := macSetting("com.apple.SoftwareUpdate", "ConfigDataInstall", "1")(h)
	if first.status == Fail || first.status == Unknown && second.status != Fail {
		return first
	}
	return second
}

// launchctl ends with 113 when the service is not loaded, which means it is off.
func macService(label, name string) func(*host) outcome {
	return func(h *host) outcome {
		out, exit, err := h.run([]string{"/bin/launchctl"}, "print", "system/"+label)
		switch {
		case err != nil:
			return unknown("%v", err)
		case exit == 0:
			return fail("%s is on", name)
		case exit == 113 || strings.Contains(out, "Could not find service"):
			return pass("%s is off", name)
		}
		return unknown("launchctl ended with %d", exit)
	}
}

func macAutoLogin(h *host) outcome {
	value, set, err := h.preference("com.apple.loginwindow", "autoLoginUser")
	switch {
	case err != nil:
		return unknown("%v", err)
	case set && value != "":
		return fail("automatic login is set for an account")
	}
	return pass("no automatic login is set")
}

var screenLockDelay = regexp.MustCompile(`screenLock delay is (\d{1,9}) seconds`)

func macScreenLock(h *host) outcome {
	out, _, err := h.run([]string{"/usr/sbin/sysadminctl"}, "-screenLock", "status")
	if err != nil {
		return unknown("%v", err)
	}
	switch m := screenLockDelay.FindStringSubmatch(out); {
	case strings.Contains(out, "screenLock is off"):
		return fail("no password is needed after sleep, for the account that ran this check")
	case strings.Contains(out, "screenLock delay is immediate"):
		return pass("a password is needed at once, for the account that ran this check")
	case m != nil:
		if n, _ := strconv.Atoi(m[1]); n > 300 {
			return fail("a password is needed only after %s seconds", m[1])
		}
		return pass("a password is needed after %s seconds, for the account that ran this check", m[1])
	}
	return unknown("unexpected answer: %s", out)
}

// macOS keeps its accounts in a directory, not in /etc/passwd.
func macRootAccounts(h *host) outcome {
	out, exit, err := h.run([]string{"/usr/bin/dscl"}, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return unknown("%v", err)
	}
	var other []string
	root := false
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == "0" {
			if f[0] == "root" {
				root = true
			} else {
				other = append(other, f[0])
			}
		}
	}
	switch {
	case len(other) > 0:
		return fail("also user ID 0: %s", list(other))
	case exit != 0 || !root:
		return unknown("the account list could not be read")
	}
	return pass("only root has user ID 0")
}
