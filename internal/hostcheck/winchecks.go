package hostcheck

// Windows checks read the registry, the account database and the exit code of
// manage-bde. A group policy value wins over the local value.

import (
	"errors"
	"io/fs"
	"strings"
)

const (
	policies = `SOFTWARE\Policies\Microsoft\`
	lsaKey   = `SYSTEM\CurrentControlSet\Control\Lsa`
	services = `SYSTEM\CurrentControlSet\Services\`
	system   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	firewall = services + `SharedAccess\Parameters\FirewallPolicy\`
	terminal = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	winlogon = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	smbKey   = services + `LanmanServer\Parameters`
)

// place is one registry value.
type place struct{ key, value string }

// number reads the first place that has the value.
func (h *host) number(places ...place) (uint64, bool, error) {
	for _, p := range places {
		n, err := h.Number(p.key, p.value)
		switch {
		case err == nil:
			return n, true, nil
		case !errors.Is(err, fs.ErrNotExist):
			return 0, false, err
		}
	}
	return 0, false, nil
}

// setting judges a number. unset is the answer when no place has the value.
func setting(name string, good func(uint64) bool, unset outcome, places ...place) func(*host) outcome {
	return func(h *host) outcome {
		n, set, err := h.number(places...)
		switch {
		case err != nil:
			return why(err, "the registry")
		case !set:
			return unset
		case !good(n):
			return fail("%s is %d", name, n)
		}
		return pass("%s is %d", name, n)
	}
}

func is(want ...uint64) func(uint64) bool {
	return func(n uint64) bool {
		for _, w := range want {
			if n == w {
				return true
			}
		}
		return false
	}
}

func firewallProfile(policy, local string) func(*host) outcome {
	return setting("EnableFirewall", is(1), unknown("the firewall profile has no stored setting"),
		place{policies + `WindowsFirewall\` + policy, "EnableFirewall"}, place{firewall + local, "EnableFirewall"})
}

var windowsChecks = []check{
	{"firewall-domain", "Firewall is on for domain networks", "Turn on Windows Firewall for the domain profile.", firewallProfile("DomainProfile", "DomainProfile")},
	{"firewall", "Firewall is on for private networks", "Turn on Windows Firewall for private networks.", firewallProfile("PrivateProfile", "StandardProfile")},
	{"firewall-public", "Firewall is on for public networks", "Turn on Windows Firewall for public networks.", firewallProfile("PublicProfile", "PublicProfile")},
	{"firewall-service", "The firewall service starts by itself", "Set the Windows Defender Firewall service to automatic start.",
		setting("start type", is(2), unknown("the firewall service was not found"), place{services + "MpsSvc", "Start"})},
	{"defender-realtime", "Microsoft Defender scans in real time", "Turn on real-time protection in Windows Security.", defenderRealtime},
	{"tamper-protection", "Defender cannot be turned off by programs", "Turn on Tamper Protection in Windows Security.", tamperProtection},
	{"smb1", "The old SMB1 protocol is off", "Remove the SMB 1.0 feature in Windows Features.", smb1},
	{"smb-signing", "The file server requires signed messages", "Turn on the policy 'Microsoft network server: digitally sign communications (always)'.",
		setting("RequireSecuritySignature", is(1), unknown("not stored here, so the Windows default applies"), place{smbKey, "RequireSecuritySignature"})},
	{"remote-login", "Remote Desktop is off", "Turn off Remote Desktop in Settings, System, unless you need it.", remoteDesktopOff},
	{"rdp-nla", "Remote Desktop asks for sign-in before it connects", "Require Network Level Authentication for Remote Desktop.", rdpNLA},
	{"uac", "User Account Control is on", "Turn on the policy 'User Account Control: run all administrators in Admin Approval Mode'.",
		setting("EnableLUA", is(1), pass("not stored here; the Windows default is on"), place{system, "EnableLUA"})},
	{"uac-prompt", "Administrators are asked before a change", "Move the User Account Control slider up in Control Panel.",
		setting("ConsentPromptBehaviorAdmin", func(n uint64) bool { return n != 0 }, pass("not stored here; the Windows default asks"), place{system, "ConsentPromptBehaviorAdmin"})},
	{"guest-account", "The guest account is off", "Disable the built-in guest account in Computer Management.", guestAccount},
	{"blank-passwords", "Blank passwords work only at the keyboard", "Turn on the policy that limits blank passwords to console sign-in.",
		setting("LimitBlankPasswordUse", is(1), pass("not stored here; the Windows default limits them"), place{lsaKey, "LimitBlankPasswordUse"})},
	{"password-length", "Passwords need at least 8 characters", "Set the minimum password length to 8 or more in the account policy.", passwordLength},
	{"account-lockout", "Accounts lock after a few wrong passwords", "Set the account lockout threshold to between 1 and 10 in the account policy.", accountLockout},
	{"auto-login", "Nobody is signed in without a password at start", "Turn off automatic sign-in (netplwiz).", autoLogin},
	{"lsa-protection", "The sign-in process is protected (LSA protection)", "Turn on Local Security Authority protection in Windows Security, Device security.",
		setting("RunAsPPL", is(1, 2), fail("RunAsPPL is not set"), place{policies + `Windows\System`, "RunAsPPL"}, place{lsaKey, "RunAsPPL"})},
	{"credential-guard", "Credential Guard is configured", "Turn on Credential Guard by group policy (Enterprise and Education editions).", credentialGuard},
	{"wdigest", "Passwords are not kept in clear text in memory", "Set UseLogonCredential of WDigest to 0.",
		setting("UseLogonCredential", is(0), pass("not stored here; the Windows default is off"), place{`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"})},
	{"ntlm-level", "Only NTLMv2 answers are sent", "Set the LAN Manager authentication level to 'Send NTLMv2 response only' or higher.",
		setting("LmCompatibilityLevel", func(n uint64) bool { return n >= 3 }, pass("not stored here; the Windows default sends NTLMv2 only"), place{lsaKey, "LmCompatibilityLevel"})},
	{"anonymous-accounts", "Anonymous users cannot list accounts", "Turn on the policy that blocks anonymous listing of SAM accounts.",
		setting("RestrictAnonymousSAM", is(1), pass("not stored here; the Windows default blocks it"), place{lsaKey, "RestrictAnonymousSAM"})},
	{"auto-updates", "Updates install by themselves", "Turn on automatic updates, and remove a policy that turns them off or only notifies.", windowsUpdates},
	{"disk-encryption", "BitLocker protects the system drive", "Turn on BitLocker or device encryption for the system drive.", bitLocker},
	{"secure-boot", "Secure Boot is on", "Turn on Secure Boot in the firmware settings.",
		setting("UEFISecureBootEnabled", is(1), unknown("not applicable: no Secure Boot state, perhaps the computer did not start with UEFI"),
			place{`SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"})},
	{"powershell-logging", "PowerShell script blocks are logged", "Turn on the policy 'PowerShell Script Block Logging'.",
		setting("EnableScriptBlockLogging", is(1), fail("script block logging is not turned on for Windows PowerShell"),
			place{policies + `Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging"})},
	{"autorun", "AutoPlay is off for all drives", "Turn on the policy 'Turn off AutoPlay' for all drives.",
		setting("NoDriveTypeAutoRun", is(255), fail("AutoPlay is not turned off by a setting for the computer"),
			place{`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun"})},
	{"llmnr", "Local name guessing (LLMNR) is off", "Turn on the policy 'Turn off multicast name resolution'.",
		setting("EnableMulticast", is(0), fail("LLMNR is not turned off"), place{policies + `Windows NT\DNSClient`, "EnableMulticast"})},
	{"installer-elevated", "Installers do not get system rights for every user", "Turn off the policy 'Always install with elevated privileges'.",
		setting("AlwaysInstallElevated", is(0), pass("the policy is not set"), place{policies + `Windows\Installer`, "AlwaysInstallElevated"})},
	{"remote-registry", "Remote Registry is off", "Disable the Remote Registry service.",
		setting("start type", is(4), unknown("the Remote Registry service was not found"), place{services + "RemoteRegistry", "Start"})},
}

func defenderRealtime(h *host) outcome {
	const sub = `Microsoft\Windows Defender\Real-Time Protection`
	off, set, err := h.number(place{`SOFTWARE\Policies\` + sub, "DisableRealtimeMonitoring"}, place{`SOFTWARE\` + sub, "DisableRealtimeMonitoring"})
	if err != nil {
		return why(err, "the registry")
	}
	if set && off != 0 {
		return fail("real-time protection is turned off")
	}
	// Another antivirus product makes Defender step back. The registry does not
	// say which product protects the computer then.
	mode, set, err := h.number(place{`SOFTWARE\Microsoft\Windows Defender`, "PassiveMode"})
	if err != nil {
		return why(err, "the registry")
	}
	if set && mode != 0 {
		return unknown("not applicable: Defender is passive, another antivirus product is in charge")
	}
	start, set, err := h.number(place{services + "WinDefend", "Start"})
	switch {
	case err != nil:
		return why(err, "the registry")
	case !set:
		return unknown("not installed: there is no Defender service")
	case start != 2:
		return unknown("the Defender service does not start by itself; another antivirus product may be in charge")
	}
	return pass("no setting turns real-time protection off")
}

func tamperProtection(h *host) outcome {
	n, set, err := h.number(place{`SOFTWARE\Microsoft\Windows Defender\Features`, "TamperProtection"})
	switch {
	case err != nil:
		return why(err, "the registry")
	case !set:
		return unknown("the tamper protection state is not stored here")
	case n == 1 || n == 5:
		return pass("tamper protection is on")
	case n == 0 || n == 4:
		return fail("tamper protection is off")
	}
	return unknown("the tamper protection state %d is not one this check knows", n)
}

func smb1(h *host) outcome {
	server, set, err := h.number(place{smbKey, "SMB1"})
	if err != nil {
		return why(err, "the registry")
	}
	if set && server != 0 {
		return fail("the SMB1 server is turned on")
	}
	client, err := h.HasKey(services + "mrxsmb10")
	if err != nil {
		return why(err, "the registry")
	}
	if client {
		start, _, err := h.number(place{services + "mrxsmb10", "Start"})
		if err != nil {
			return why(err, "the registry")
		}
		if start != 4 {
			return fail("the SMB1 client driver is installed and enabled")
		}
	}
	if !set {
		driver, err := h.HasKey(services + "srv")
		if err != nil {
			return why(err, "the registry")
		}
		if driver {
			if start, _, err := h.number(place{services + "srv", "Start"}); err != nil {
				return why(err, "the registry")
			} else if start != 4 {
				return unknown("the SMB1 server setting is not stored and its driver exists; check Windows Features")
			}
		}
	}
	return pass("SMB1 is not installed or turned off")
}

var denyRemote = []place{{policies + `Windows NT\Terminal Services`, "fDenyTSConnections"}, {terminal, "fDenyTSConnections"}}

func remoteDesktopOff(h *host) outcome {
	return setting("fDenyTSConnections", is(1), unknown("the Remote Desktop setting is not stored"), denyRemote...)(h)
}

func rdpNLA(h *host) outcome {
	denied, set, err := h.number(denyRemote...)
	switch {
	case err != nil:
		return why(err, "the registry")
	case set && denied == 1:
		return unknown("not applicable: Remote Desktop is off")
	}
	return setting("UserAuthentication", is(1), unknown("the sign-in setting is not stored"),
		place{policies + `Windows NT\Terminal Services`, "UserAuthentication"},
		place{terminal + `\WinStations\RDP-Tcp`, "UserAuthentication"})(h)
}

func guestAccount(h *host) outcome {
	accounts, err := h.Accounts()
	if err != nil {
		return why(err, "the local accounts")
	}
	for _, a := range accounts {
		if a.RID == 501 { // the built-in guest, whatever its name is
			if !a.Disabled {
				return fail("the guest account %s is enabled", a.Name)
			}
			return pass("the guest account is disabled")
		}
	}
	return unknown("not applicable: no built-in guest account was listed (a domain controller has none)")
}

func passwordLength(h *host) outcome {
	p, err := h.Policy()
	if err != nil {
		return why(err, "the password policy")
	}
	if p.MinPasswordLength < 8 {
		return fail("the minimum length is %d", p.MinPasswordLength)
	}
	return pass("the minimum length is %d", p.MinPasswordLength)
}

func accountLockout(h *host) outcome {
	p, err := h.Policy()
	if err != nil {
		return why(err, "the lockout policy")
	}
	switch {
	case p.LockoutThreshold == 0:
		return fail("accounts never lock")
	case p.LockoutThreshold > 10:
		return fail("accounts lock only after %d wrong passwords", p.LockoutThreshold)
	}
	return pass("accounts lock after %d wrong passwords", p.LockoutThreshold)
}

func autoLogin(h *host) outcome {
	// AutoAdminLogon is text. A stored password is never read.
	value, err := h.Text(winlogon, "AutoAdminLogon")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return pass("automatic sign-in is not set")
	case err != nil:
		return why(err, "the registry")
	case strings.TrimSpace(value) == "1":
		return fail("automatic sign-in is turned on")
	}
	return pass("automatic sign-in is off")
}

func credentialGuard(h *host) outcome {
	if edition, err := h.Text(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "EditionID"); err == nil && strings.HasPrefix(edition, "Core") {
		return unknown("not applicable: Windows Home does not have Credential Guard")
	}
	return setting("LsaCfgFlags", is(1, 2), unknown("not configured here; whether Windows turned it on by default cannot be read from the registry"),
		place{policies + `Windows\DeviceGuard`, "LsaCfgFlags"}, place{lsaKey, "LsaCfgFlags"})(h)
}

func windowsUpdates(h *host) outcome {
	const au = policies + `Windows\WindowsUpdate\AU`
	start, set, err := h.number(place{services + "wuauserv", "Start"})
	switch {
	case err != nil:
		return why(err, "the registry")
	case set && start == 4:
		return fail("the Windows Update service is disabled")
	}
	off, _, err := h.number(place{au, "NoAutoUpdate"})
	if err != nil {
		return why(err, "the registry")
	}
	if off == 1 {
		return fail("a policy turns automatic updates off")
	}
	option, set, err := h.number(place{au, "AUOptions"})
	switch {
	case err != nil:
		return why(err, "the registry")
	case set && (option == 2 || option == 3):
		return fail("a policy installs updates only when a person says so (AUOptions %d)", option)
	case !set && off != 1 && start != 0:
		return pass("no setting turns automatic updates off; a pause in Settings is not seen")
	}
	return pass("automatic updates are not turned off")
}

// bitLocker uses the exit code of manage-bde, which does not depend on the
// display language: 0 is protected and 1 is not.
func bitLocker(h *host) outcome {
	if !h.Admin {
		return unknown("not enough rights: run as administrator to read the BitLocker state")
	}
	drive := "C:"
	if len(h.System) > 1 && h.System[1] == ':' {
		drive = h.System[:2]
	}
	_, exit, err := h.run([]string{h.System + `\manage-bde.exe`}, "-status", "-protectionaserrorlevel", drive)
	switch {
	case errors.Is(err, errNoProgram):
		return unknown("not installed: this Windows has no BitLocker tool")
	case err != nil:
		return unknown("%v", err)
	case exit == 0:
		return pass("BitLocker protection is on for %s", drive)
	case exit == 1:
		return fail("BitLocker protection is off for %s", drive)
	}
	return unknown("manage-bde ended with %d", exit)
}
