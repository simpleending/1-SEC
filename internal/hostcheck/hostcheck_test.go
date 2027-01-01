package hostcheck

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// fake is a computer made of sample files, program outputs and registry values.
type fake struct {
	os       string
	admin    bool
	path     string
	files    map[string]string
	metas    map[string]Meta
	runs     map[string]answer // "program arg arg"
	reg      map[string]any    // "key|value"
	keys     map[string]bool
	accounts []Account
	policy   Policy
	ran      []string
}

type answer struct {
	out  string
	exit int
	err  error
}

func (f *fake) clone() *fake {
	c := *f
	c.files, c.metas, c.runs = maps.Clone(f.files), maps.Clone(f.metas), maps.Clone(f.runs)
	c.reg, c.keys, c.accounts = maps.Clone(f.reg), maps.Clone(f.keys), slices.Clone(f.accounts)
	return &c
}

func (f *fake) env() *Env {
	stat := func(name string) (Meta, error) {
		if m, ok := f.metas[name]; ok {
			return m, nil
		}
		if _, ok := f.files[name]; ok {
			return Meta{Mode: 0o644, OwnerSet: true}, nil
		}
		return Meta{}, fs.ErrNotExist
	}
	return &Env{
		OS: f.os, Admin: f.admin, Path: f.path, System: `C:\Windows\system32`,
		Read: func(name string) ([]byte, error) {
			if data, ok := f.files[name]; ok {
				return []byte(data), nil
			}
			return nil, fs.ErrNotExist
		},
		Stat: stat,
		Glob: func(pattern string) ([]string, error) {
			var found []string
			for name := range f.files {
				if ok, err := path.Match(pattern, name); err != nil {
					return nil, err
				} else if ok {
					found = append(found, name)
				}
			}
			return found, nil
		},
		Run: func(_ context.Context, program string, args ...string) (string, int, error) {
			line := strings.Join(append([]string{program}, args...), " ")
			f.ran = append(f.ran, line)
			if a, ok := f.runs[line]; ok {
				return a.out, a.exit, a.err
			}
			return "", 1, nil
		},
		Number: func(key, value string) (uint64, error) {
			if n, ok := f.reg[key+"|"+value].(int); ok {
				return uint64(n), nil
			}
			return 0, fs.ErrNotExist
		},
		Text: func(key, value string) (string, error) {
			if s, ok := f.reg[key+"|"+value].(string); ok {
				return s, nil
			}
			return "", fs.ErrNotExist
		},
		HasKey:   func(key string) (bool, error) { return f.keys[key], nil },
		Accounts: func() ([]Account, error) { return f.accounts, nil },
		Policy:   func() (Policy, error) { return f.policy, nil },
	}
}

func results(f *fake) map[string]Result {
	out := map[string]Result{}
	for _, r := range Run(context.Background(), f.env()) {
		out[r.ID] = r
	}
	return out
}

const sshdT = `port 22
permitrootlogin no
passwordauthentication no
permitemptypasswords no
maxauthtries 4
logingracetime 60
x11forwarding no
` + sshLists

const sshLists = `kexalgorithms mlkem768x25519-sha256,curve25519-sha256
hostkeyalgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr
macs hmac-sha2-256-etm@openssh.com,hmac-sha1
`

const nftUfw = `table ip filter {
	chain ufw-before-input {
		iifname "lo" counter packets 0 bytes 0 accept
	}
	chain INPUT {
		type filter hook input priority filter; policy drop;
		counter packets 10 bytes 600 jump ufw-before-input
	}
}
`

const nftDockerOnly = `table ip filter {
	chain DOCKER {
		iifname != "docker0" oifname "docker0" counter packets 0 bytes 0 drop
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter jump DOCKER
	}
	chain INPUT {
		type filter hook input priority filter; policy accept;
		iifname "lo" accept comment "never drop this"
	}
}
`

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

// SSH on all addresses and MySQL on 127.0.0.1.
const tcpGood = tcpHeader + `   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   111        0 2 1 0000000000000000
`

func root(mode fs.FileMode) Meta { return Meta{Mode: mode, OwnerSet: true} }

func linuxGood() *fake {
	f := &fake{os: "linux", admin: true, path: "/usr/local/bin:/usr/bin:/bin", metas: map[string]Meta{}, runs: map[string]answer{}}
	f.files = map[string]string{
		"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
		"/etc/passwd":          "root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n",
		"/etc/shadow":          "root:*:19000:0:99999:7:::\nana:$y$j9T$abc$def:19000:0:99999:7:::\n",
		"/etc/group":           "root:x:0:\n",
		"/etc/sudoers":         "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n# %wheel ALL=(ALL) NOPASSWD: ALL\n@includedir /etc/sudoers.d\n",
		"/etc/sudoers.d/admin": "ana ALL=(ALL) ALL\n",
		"/etc/sudoers.d/x.bak": "ana ALL=(ALL) NOPASSWD: ALL\n", // sudo skips names with a dot
		"/etc/crontab":         "17 * * * * root run-parts /etc/cron.hourly\n",
		"/etc/os-release":      "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n",

		"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",

		"/proc/sys/kernel/randomize_va_space":             "2\n",
		"/proc/sys/kernel/kptr_restrict":                  "1\n",
		"/proc/sys/kernel/dmesg_restrict":                 "1\n",
		"/proc/sys/kernel/yama/ptrace_scope":              "1\n",
		"/proc/sys/net/ipv4/tcp_syncookies":               "1\n",
		"/proc/sys/net/ipv4/conf/all/accept_redirects":    "0\n",
		"/proc/sys/net/ipv4/conf/eth0/accept_redirects":   "0\n",
		"/proc/sys/net/ipv4/conf/all/accept_source_route": "0\n",
		"/proc/sys/fs/protected_symlinks":                 "1\n",
		"/proc/sys/fs/protected_hardlinks":                "1\n",
		"/proc/sys/fs/suid_dumpable":                      "2\n",
		"/proc/self/mounts":                               "/dev/sda2 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n",
		"/proc/self/mountinfo":                            "26 1 253:1 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw\n",
		"/proc/net/tcp":                                   tcpGood,
		"/proc/net/tcp6":                                  tcpHeader,
		"/sys/dev/block/253:1/dm/uuid":                    "LVM-abcdef\n",
		"/sys/dev/block/253:1/slaves/dm-0/dm/uuid":        "CRYPT-LUKS2-0123-cryptroot\n",
		secureBootVariable:                                "\x06\x00\x00\x00\x01",
	}
	for name, mode := range map[string]fs.FileMode{
		"/etc/shadow": 0o640, "/etc/sudoers": 0o440, "/etc/sudoers.d/admin": 0o440, "/etc/sudoers.d/x.bak": 0o440, "/etc/crontab": 0o600,
		"/usr/sbin/sshd": 0o755, "/usr/bin/unattended-upgrade": 0o755, "/usr/bin/systemctl": 0o755, "/usr/sbin/nft": 0o755, "/usr/sbin/auditd": 0o750,
		"/run/systemd/system": fs.ModeDir | 0o755, "/sys/firmware/efi": fs.ModeDir | 0o755, "/sys/dev/block/253:1": fs.ModeDir | 0o755,
		"/usr/local/sbin": fs.ModeDir | 0o755, "/usr/local/bin": fs.ModeDir | 0o755, "/usr/sbin": fs.ModeDir | 0o755,
		"/usr/bin": fs.ModeDir | 0o755, "/sbin": fs.ModeDir | 0o755, "/bin": fs.ModeDir | 0o755,
		"/var/run/docker.sock": fs.ModeSocket | 0o660,
	} {
		f.metas[name] = root(mode)
	}
	f.runs["/usr/sbin/sshd -T"] = answer{out: sshdT}
	f.runs["/usr/sbin/nft list ruleset"] = answer{out: nftUfw}
	for _, unit := range []string{"systemd-timesyncd", "auditd"} {
		f.runs["/usr/bin/systemctl is-active "+unit] = answer{out: "active\n"}
	}
	f.runs["/usr/bin/systemctl is-enabled apt-daily-upgrade.timer"] = answer{out: "enabled\n"}
	return f
}

// Each entry breaks one thing on a good computer.
var linuxBad = map[string]func(*fake){
	"ssh-root-login":      func(f *fake) { sshd(f, "permitrootlogin no", "permitrootlogin yes") },
	"ssh-password-auth":   func(f *fake) { sshd(f, "passwordauthentication no", "passwordauthentication yes") },
	"ssh-empty-passwords": func(f *fake) { sshd(f, "permitemptypasswords no", "permitemptypasswords yes") },
	"ssh-max-auth-tries":  func(f *fake) { sshd(f, "maxauthtries 4", "maxauthtries 6") },
	"ssh-login-grace":     func(f *fake) { sshd(f, "logingracetime 60", "logingracetime 0") },
	"ssh-x11-forwarding":  func(f *fake) { sshd(f, "x11forwarding no", "x11forwarding yes") },
	"ssh-old-algorithms":  func(f *fake) { sshd(f, "aes128-ctr", "aes128-ctr,3des-cbc") },
	"ssh-quantum-safe": func(f *fake) {
		sshd(f, "mlkem768x25519-sha256,", "")
		f.metas["/usr/bin/ssh"] = root(0o755)
		f.runs["/usr/bin/ssh -Q kex"] = answer{out: "curve25519-sha256\nmlkem768x25519-sha256\n"}
	},
	"root-accounts":       func(f *fake) { f.files["/etc/passwd"] += "toor:x:0:0::/root:/bin/sh\n" },
	"empty-passwords":     func(f *fake) { f.files["/etc/shadow"] += "guest::19000:0:99999:7:::\n" },
	"passwd-permissions":  func(f *fake) { f.metas["/etc/passwd"] = root(0o666) },
	"shadow-permissions":  func(f *fake) { f.metas["/etc/shadow"] = root(0o644) },
	"group-permissions":   func(f *fake) { f.metas["/etc/group"] = Meta{Mode: 0o644, UID: 1000, OwnerSet: true} },
	"sudoers-permissions": func(f *fake) { f.metas["/etc/sudoers.d/admin"] = root(0o666) },
	"sudo-nopasswd":       func(f *fake) { f.files["/etc/sudoers.d/admin"] = "ana ALL=(ALL) NOPASSWD: /usr/bin/apt\n" },
	"crontab-permissions": func(f *fake) { f.metas["/etc/crontab"] = root(0o666) },
	"path-writable":       func(f *fake) { f.metas["/usr/local/bin"] = root(fs.ModeDir | 0o777) },
	"firewall":            func(f *fake) { f.runs["/usr/sbin/nft list ruleset"] = answer{out: nftDockerOnly} },
	"auto-updates": func(f *fake) {
		f.files["/etc/apt/apt.conf.d/99local"] = "APT::Periodic::Unattended-Upgrade \"0\";\n"
	},
	"aslr":              setFile("/proc/sys/kernel/randomize_va_space", "0\n"),
	"kernel-pointers":   setFile("/proc/sys/kernel/kptr_restrict", "0\n"),
	"kernel-log":        setFile("/proc/sys/kernel/dmesg_restrict", "0\n"),
	"ptrace-scope":      setFile("/proc/sys/kernel/yama/ptrace_scope", "0\n"),
	"syn-cookies":       setFile("/proc/sys/net/ipv4/tcp_syncookies", "0\n"),
	"icmp-redirects":    setFile("/proc/sys/net/ipv4/conf/eth0/accept_redirects", "1\n"),
	"source-routing":    setFile("/proc/sys/net/ipv4/conf/all/accept_source_route", "1\n"),
	"link-protection":   setFile("/proc/sys/fs/protected_hardlinks", "0\n"),
	"setuid-core-dumps": setFile("/proc/sys/fs/suid_dumpable", "1\n"),
	"tmp-mount":         setFile("/proc/self/mounts", "/dev/sda2 / ext4 rw 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n"),
	"shm-mount":         setFile("/proc/self/mounts", "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"),
	"time-sync": func(f *fake) {
		f.runs["/usr/bin/systemctl is-active systemd-timesyncd"] = answer{out: "inactive\n", exit: 3}
	},
	"audit-daemon": func(f *fake) {
		f.runs["/usr/bin/systemctl is-active auditd"] = answer{out: "inactive\n", exit: 3}
	},
	// Redis on every IPv6 address.
	"exposed-services": setFile("/proc/net/tcp6", tcpHeader+"   0: 00000000000000000000000000000000:18EB 00000000000000000000000000000000:0000 0A 0 0 0\n"),
	"docker-socket":    func(f *fake) { f.metas["/var/run/docker.sock"] = root(fs.ModeSocket | 0o666) },
	"secure-boot":      setFile(secureBootVariable, "\x06\x00\x00\x00\x00"),
	"disk-encryption": func(f *fake) {
		f.files["/proc/self/mountinfo"] = "26 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw\n"
		f.metas["/sys/dev/block/8:2"] = root(fs.ModeDir | 0o755)
	},
}

func sshd(f *fake, old, new string) {
	f.runs["/usr/sbin/sshd -T"] = answer{out: strings.Replace(sshdT, old, new, 1)}
}

func setFile(name, data string) func(*fake) { return func(f *fake) { f.files[name] = data } }

func macGood() *fake {
	f := &fake{os: "darwin", admin: true, path: "/usr/bin:/bin", metas: map[string]Meta{}, runs: map[string]answer{}}
	f.files = map[string]string{
		"/etc/ssh/sshd_config": "#PermitRootLogin prohibit-password\nPasswordAuthentication no\n" + sshLists,
		"/etc/passwd":          "root:*:0:0:System Administrator:/var/root:/bin/sh\n",
		"/etc/sudoers":         "root ALL = (ALL) ALL\n%admin ALL = (ALL) ALL\n",
	}
	for _, name := range []string{"/usr/bin/fdesetup", "/usr/sbin/spctl", socketFilter, "/usr/bin/csrutil", "/usr/bin/defaults", "/bin/launchctl", "/usr/sbin/sysadminctl", "/usr/bin/dscl"} {
		f.metas[name] = root(0o755)
	}
	for _, name := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"} {
		f.metas[name] = root(fs.ModeDir | 0o755)
	}
	f.metas["/etc/sudoers"] = root(0o440)
	say := func(line, out string) { f.runs[line] = answer{out: out} }
	say("/usr/bin/fdesetup status", "FileVault is On.\n")
	say("/usr/sbin/spctl --status", "assessments enabled\n")
	say(socketFilter+" --getglobalstate", "Firewall is enabled. (State = 1) \n")
	say(socketFilter+" --getstealthmode", "Firewall stealth mode is on\n")
	say("/usr/bin/csrutil status", "System Integrity Protection status: enabled.\n")
	say("/usr/bin/csrutil authenticated-root status", "Authenticated Root status: enabled\n")
	say("/usr/sbin/sysadminctl -screenLock status", "2027-01-01 10:00:00.000 sysadminctl[1:2] screenLock delay is immediate\n")
	say("/usr/bin/dscl . -list /Users UniqueID", "_www                     70\nana                      501\nroot                     0\n")
	for domain, keys := range map[string]map[string]string{
		"com.apple.SoftwareUpdate":                 {"AutomaticCheckEnabled": "1", "AutomaticDownload": "1", "CriticalUpdateInstall": "1", "ConfigDataInstall": "1", "AutomaticallyInstallMacOSUpdates": "1"},
		"com.apple.commerce":                       {"AutoUpdate": "1"},
		"com.apple.loginwindow":                    {"GuestEnabled": "0"},
		"SystemConfiguration/com.apple.smb.server": {"AllowGuestAccess": "0"},
	} {
		for key, value := range keys {
			f.runs["/usr/bin/defaults read /Library/Managed Preferences/"+domain+" "+key] = missing(domain)
			say("/usr/bin/defaults read /Library/Preferences/"+domain+" "+key, value+"\n")
		}
	}
	for _, dir := range []string{"/Library/Managed Preferences/", "/Library/Preferences/"} {
		f.runs["/usr/bin/defaults read "+dir+"com.apple.loginwindow autoLoginUser"] = missing("autoLoginUser")
	}
	for _, label := range []string{"com.openssh.sshd", "com.apple.screensharing", "com.apple.smbd", "com.apple.AEServer"} {
		f.runs["/bin/launchctl print system/"+label] = answer{out: `Could not find service "` + label + `" in domain for system` + "\n", exit: 113}
	}
	return f
}

func missing(name string) answer {
	return answer{out: "The domain/default pair of (" + name + ") does not exist\n", exit: 1}
}

func set(line, out string) func(*fake) { return func(f *fake) { f.runs[line] = answer{out: out} } }

func pref(domain, key, value string) func(*fake) {
	return set("/usr/bin/defaults read /Library/Preferences/"+domain+" "+key, value+"\n")
}

func loaded(label string) func(*fake) {
	return set("/bin/launchctl print system/"+label, "system/"+label+" = {\n\tstate = running\n}\n")
}

var macBad = map[string]func(*fake){
	"disk-encryption":  set("/usr/bin/fdesetup status", "FileVault is Off.\n"),
	"gatekeeper":       func(f *fake) { f.runs["/usr/sbin/spctl --status"] = answer{out: "assessments disabled\n", exit: 1} },
	"firewall":         set(socketFilter+" --getglobalstate", "Firewall is disabled. (State = 0) \n"),
	"firewall-stealth": set(socketFilter+" --getstealthmode", "Stealth mode disabled\n"),
	"system-integrity": set("/usr/bin/csrutil status", "System Integrity Protection status: disabled.\n"),
	"sealed-system":    set("/usr/bin/csrutil authenticated-root status", "Authenticated Root status: disabled\n"),
	"auto-updates":     pref("com.apple.SoftwareUpdate", "AutomaticCheckEnabled", "0"),
	"update-download":  pref("com.apple.SoftwareUpdate", "AutomaticDownload", "0"),
	"security-updates": pref("com.apple.SoftwareUpdate", "ConfigDataInstall", "0"),
	"os-updates":       pref("com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates", "0"),
	"app-updates":      pref("com.apple.commerce", "AutoUpdate", "0"),
	"remote-login":     loaded("com.openssh.sshd"),
	"screen-sharing":   loaded("com.apple.screensharing"),
	"file-sharing":     loaded("com.apple.smbd"),
	"remote-events":    loaded("com.apple.AEServer"),
	"guest-account":    pref("com.apple.loginwindow", "GuestEnabled", "1"),
	"smb-guest":        pref("SystemConfiguration/com.apple.smb.server", "AllowGuestAccess", "1"),
	"auto-login":       pref("com.apple.loginwindow", "autoLoginUser", "ana"),
	"screen-lock":      set("/usr/sbin/sysadminctl -screenLock status", "sysadminctl[1:2] screenLock delay is 3600 seconds\n"),
	"root-accounts":    set("/usr/bin/dscl . -list /Users UniqueID", "root 0\nbackdoor 0\n"),

	"passwd-permissions":  func(f *fake) { f.metas["/etc/passwd"] = root(0o666) },
	"sudoers-permissions": func(f *fake) { f.metas["/etc/sudoers"] = root(0o644 | 0o020) },
	"sudo-nopasswd":       setFile("/etc/sudoers", "%admin ALL = (ALL) NOPASSWD: ALL\n"),
	"path-writable":       func(f *fake) { f.path = "/usr/bin:." },
	"ssh-root-login":      setFile("/etc/ssh/sshd_config", "PermitRootLogin yes\nPasswordAuthentication no\n"),
	"ssh-password-auth":   setFile("/etc/ssh/sshd_config", "# default is yes\n"),
	"ssh-empty-passwords": setFile("/etc/ssh/sshd_config", "PermitEmptyPasswords yes\n"),
	"ssh-old-algorithms":  setFile("/etc/ssh/sshd_config", "KexAlgorithms diffie-hellman-group1-sha1\n"),
	"ssh-quantum-safe": func(f *fake) {
		f.files["/etc/ssh/sshd_config"] = "KexAlgorithms curve25519-sha256\n"
		f.metas["/usr/bin/ssh"] = root(0o755)
		f.runs["/usr/bin/ssh -Q kex"] = answer{out: "sntrup761x25519-sha512@openssh.com\n"}
	},
}

const fw = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`

func windowsGood() *fake {
	f := &fake{os: "windows", admin: true, runs: map[string]answer{}, files: map[string]string{}, keys: map[string]bool{}}
	f.metas = map[string]Meta{`C:\Windows\system32\manage-bde.exe`: {Mode: 0o666}}
	f.runs[`C:\Windows\system32\manage-bde.exe -status -protectionaserrorlevel C:`] = answer{out: "BitLocker-Laufwerkverschl\x81sselung\n"}
	f.accounts = []Account{{Name: "Administrator", RID: 500, Disabled: true}, {Name: "Gast", RID: 501, Disabled: true}}
	f.policy = Policy{MinPasswordLength: 14, LockoutThreshold: 5}
	f.reg = map[string]any{
		fw + "DomainProfile|EnableFirewall":                                              1,
		fw + "StandardProfile|EnableFirewall":                                            1,
		fw + "PublicProfile|EnableFirewall":                                              1,
		services + "MpsSvc|Start":                                                        2,
		services + "WinDefend|Start":                                                     2,
		`SOFTWARE\Microsoft\Windows Defender\Features|TamperProtection`:                  5,
		smbKey + "|RequireSecuritySignature":                                             1,
		terminal + "|fDenyTSConnections":                                                 1,
		system + "|EnableLUA":                                                            1,
		system + "|ConsentPromptBehaviorAdmin":                                           5,
		lsaKey + "|RunAsPPL":                                                             2,
		lsaKey + "|LsaCfgFlags":                                                          1,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion|EditionID`:                         "Enterprise",
		services + "wuauserv|Start":                                                      3,
		`SYSTEM\CurrentControlSet\Control\SecureBoot\State|UEFISecureBootEnabled`:        1,
		policies + `Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging`:      1,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoDriveTypeAutoRun`: 255,
		policies + `Windows NT\DNSClient|EnableMulticast`:                                0,
		services + "RemoteRegistry|Start":                                                4,
	}
	return f
}

func reg(name string, value any) func(*fake) { return func(f *fake) { f.reg[name] = value } }

var windowsBad = map[string]func(*fake){
	"firewall-domain": reg(fw+"DomainProfile|EnableFirewall", 0),
	// A group policy wins over the local value.
	"firewall":          reg(policies+`WindowsFirewall\PrivateProfile|EnableFirewall`, 0),
	"firewall-public":   reg(fw+"PublicProfile|EnableFirewall", 0),
	"firewall-service":  reg(services+"MpsSvc|Start", 4),
	"defender-realtime": reg(`SOFTWARE\Microsoft\Windows Defender\Real-Time Protection|DisableRealtimeMonitoring`, 1),
	"tamper-protection": reg(`SOFTWARE\Microsoft\Windows Defender\Features|TamperProtection`, 4),
	"smb1":              reg(smbKey+"|SMB1", 1),
	"smb-signing":       reg(smbKey+"|RequireSecuritySignature", 0),
	"remote-login":      reg(terminal+"|fDenyTSConnections", 0),
	"rdp-nla": func(f *fake) {
		rdpOn(f)
		f.reg[terminal+`\WinStations\RDP-Tcp|UserAuthentication`] = 0
	},
	"uac":                reg(system+"|EnableLUA", 0),
	"uac-prompt":         reg(system+"|ConsentPromptBehaviorAdmin", 0),
	"guest-account":      func(f *fake) { f.accounts[1].Disabled = false },
	"blank-passwords":    reg(lsaKey+"|LimitBlankPasswordUse", 0),
	"password-length":    func(f *fake) { f.policy.MinPasswordLength = 0 },
	"account-lockout":    func(f *fake) { f.policy.LockoutThreshold = 0 },
	"auto-login":         reg(winlogon+"|AutoAdminLogon", "1"),
	"lsa-protection":     reg(lsaKey+"|RunAsPPL", 0),
	"credential-guard":   reg(lsaKey+"|LsaCfgFlags", 0),
	"wdigest":            reg(`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential`, 1),
	"ntlm-level":         reg(lsaKey+"|LmCompatibilityLevel", 1),
	"anonymous-accounts": reg(lsaKey+"|RestrictAnonymousSAM", 0),
	"auto-updates":       reg(policies+`Windows\WindowsUpdate\AU|AUOptions`, 2),
	"disk-encryption": func(f *fake) {
		f.runs[`C:\Windows\system32\manage-bde.exe -status -protectionaserrorlevel C:`] = answer{exit: 1}
	},
	"secure-boot":        reg(`SYSTEM\CurrentControlSet\Control\SecureBoot\State|UEFISecureBootEnabled`, 0),
	"powershell-logging": reg(policies+`Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging`, 0),
	"autorun":            reg(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoDriveTypeAutoRun`, 0x91),
	"llmnr":              func(f *fake) { delete(f.reg, policies+`Windows NT\DNSClient|EnableMulticast`) },
	"installer-elevated": reg(policies+`Windows\Installer|AlwaysInstallElevated`, 1),
	"remote-registry":    reg(services+"RemoteRegistry|Start", 3),
}

func rdpOn(f *fake) {
	f.reg[terminal+"|fDenyTSConnections"] = 0
	f.reg[terminal+`\WinStations\RDP-Tcp|UserAuthentication`] = 1
}

// Every check of every system passes on the good sample and fails on the bad one.
func TestEveryCheckPassesAndFails(t *testing.T) {
	for _, system := range []struct {
		good *fake
		bad  map[string]func(*fake)
	}{{linuxGood(), linuxBad}, {macGood(), macBad}, {windowsGood(), windowsBad}} {
		t.Run(system.good.os, func(t *testing.T) {
			table := checks(system.good.os)
			if len(table) < 25 || len(table) > 36 {
				t.Errorf("%d checks", len(table))
			}
			sample := system.good.clone()
			// Sign-in before connecting is only a question when Remote Desktop is on.
			if sample.os == "windows" {
				on := sample.clone()
				rdpOn(on)
				if r := results(on)["rdp-nla"]; r.Status != Pass {
					t.Errorf("good rdp-nla: %+v", r)
				}
			}
			good := results(sample)
			if len(good) != len(table) {
				t.Fatalf("%d results for %d checks: an ID is used twice", len(good), len(table))
			}
			for _, c := range table {
				if r := good[c.id]; c.id != "rdp-nla" && (r.Status != Pass || r.Fix != "" || r.Detail == "") {
					t.Errorf("good %s: %+v", c.id, r)
				}
				breakIt := system.bad[c.id]
				if breakIt == nil {
					t.Errorf("%s has no failing sample", c.id)
					continue
				}
				f := system.good.clone()
				breakIt(f)
				if r := results(f)[c.id]; r.Status != Fail || r.Fix == "" || r.Detail == "" {
					t.Errorf("bad %s: %+v", c.id, r)
				}
			}
			for id := range system.bad {
				if _, ok := good[id]; !ok {
					t.Errorf("sample for a check that does not exist: %s", id)
				}
			}
		})
	}
}

// Without rights nothing may pass.
func TestNoRightsNeverPass(t *testing.T) {
	denied := fs.ErrPermission
	for _, goos := range []string{"linux", "darwin", "windows"} {
		env := &Env{
			OS: goos, Path: "/usr/bin", System: `C:\Windows\system32`,
			Read: func(string) ([]byte, error) { return nil, denied },
			// The programs and folders are seen, their content is not.
			Stat: func(string) (Meta, error) { return Meta{}, denied },
			Glob: func(string) ([]string, error) { return nil, denied },
			Run: func(context.Context, string, ...string) (string, int, error) {
				return "", -1, denied
			},
			Number:   func(string, string) (uint64, error) { return 0, denied },
			Text:     func(string, string) (string, error) { return "", denied },
			HasKey:   func(string) (bool, error) { return false, denied },
			Accounts: func() ([]Account, error) { return nil, denied },
			Policy:   func() (Policy, error) { return Policy{}, denied },
		}
		for _, r := range Run(context.Background(), env) {
			if r.Status == Pass {
				t.Errorf("%s %s passed without rights: %s", goos, r.ID, r.Detail)
			}
		}
	}
}

func TestStoppedRunIsUnknown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := Summarize(Run(ctx, linuxGood().env()))
	if s.Pass != 0 || s.Fail != 0 || s.Unknown != len(linuxChecks) {
		t.Fatalf("%+v", s)
	}
}

func TestSSHConfigFiles(t *testing.T) {
	ssh := func(main string, extra map[string]string, id string) Result {
		f := linuxGood()
		delete(f.runs, "/usr/sbin/sshd -T") // as without root: it ends with an error
		f.files["/etc/ssh/sshd_config"] = main
		maps.Copy(f.files, extra)
		return results(f)[id]
	}
	dropIn := map[string]string{"/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\n"}
	// The included file comes first, so its value wins.
	r := ssh("Include sshd_config.d/*.conf\nPasswordAuthentication no\n", dropIn, "ssh-password-auth")
	if r.Status != Fail || !strings.Contains(r.Detail, "configuration files") {
		t.Errorf("include: %+v", r)
	}
	r = ssh("PasswordAuthentication=no\nInclude /etc/ssh/sshd_config.d/*.conf\n", dropIn, "ssh-password-auth")
	if r.Status != Pass {
		t.Errorf("first value wins: %+v", r)
	}
	r = ssh("PasswordAuthentication no\nMatch User backup\n  PasswordAuthentication yes\n", nil, "ssh-password-auth")
	if r.Status != Unknown || !strings.Contains(r.Detail, "Match") {
		t.Errorf("match: %+v", r)
	}
	// A Match in an included file ends with that file.
	r = ssh("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
		map[string]string{"/etc/ssh/sshd_config.d/a.conf": "Match User x\n  PermitRootLogin no\n"}, "ssh-root-login")
	if r.Status != Fail {
		t.Errorf("match scope: %+v", r)
	}
	r = ssh("Include /etc/ssh/sshd_config\n", nil, "ssh-root-login")
	if r.Status != Unknown || !strings.Contains(r.Detail, "too many") {
		t.Errorf("include loop: %+v", r)
	}
	// The same password can come in the keyboard-interactive way.
	for text, want := range map[string]string{
		"UsePAM yes\n": Fail, "UsePAM yes\nKbdInteractiveAuthentication no\n": Pass, "UsePAM yes\nChallengeResponseAuthentication no\n": Pass,
		"KbdInteractiveAuthentication yes\n": Pass, "UsePAM yes\nAuthenticationMethods publickey,keyboard-interactive\n": Pass,
		"UsePAM yes\nAuthenticationMethods publickey keyboard-interactive\n":                              Fail,
		"UsePAM yes\nKbdInteractiveAuthentication no\nMatch User x\n  KbdInteractiveAuthentication yes\n": Unknown,
	} {
		if r := ssh("PasswordAuthentication no\n"+text, nil, "ssh-password-auth"); r.Status != want {
			t.Errorf("%q: %+v", text, r)
		}
	}
	f := linuxGood()
	delete(f.metas, "/usr/sbin/sshd")
	delete(f.files, "/etc/ssh/sshd_config")
	if r := results(f)["ssh-root-login"]; r.Status != Unknown || !strings.Contains(r.Detail, "not installed") {
		t.Errorf("no server: %+v", r)
	}
}

func TestFirewallSources(t *testing.T) {
	firewallOf := func(change func(*fake)) Result {
		f := linuxGood()
		change(f)
		return results(f)["firewall"]
	}
	noNft := func(f *fake) { delete(f.metas, "/usr/sbin/nft"); f.metas["/usr/sbin/iptables"] = root(0o755) }
	iptables := func(rules string) func(*fake) {
		return func(f *fake) { noNft(f); f.runs["/usr/sbin/iptables -S"] = answer{out: rules} }
	}
	nftDrop := func(rules string) func(*fake) {
		return func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{out: "table inet x {\n\tchain i {\n\t\ttype filter hook input priority 0; policy drop;\n\t\t" + rules + "\n\t}\n}\n"}
		}
	}
	nft := func(rules string) func(*fake) {
		return func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{out: "table inet x {\n\tchain i {\n\t\ttype filter hook input priority 0; policy accept;\n\t\t" + rules + "\n\t}\n}\n"}
		}
	}
	for name, c := range map[string]struct {
		change func(*fake)
		want   string
	}{
		"iptables policy":              {iptables("-P INPUT DROP\n"), Pass},
		"iptables jump":                {iptables("-P INPUT ACCEPT\n-N f\n-A INPUT -j f\n-A f -j REJECT\n"), Pass},
		"iptables block of one sender": {iptables("-P INPUT ACCEPT\n-A INPUT -s 203.0.113.5/32 -j DROP\n"), Fail},
		"iptables all but some":        {iptables("-P INPUT ACCEPT\n-A INPUT ! -s 10.0.0.0/8 -j DROP\n"), Pass},
		"iptables set of senders":      {iptables("-P INPUT ACCEPT\n-A INPUT -m set --match-set f2b-sshd src -j DROP\n"), Fail},
		"nft fail2ban": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{out: "table inet f2b-table {\n\tset addr-set-sshd {\n\t\ttype ipv4_addr\n\t\telements = { 192.0.2.1,\n\t\t\t     192.0.2.2 }\n\t}\n\tchain f2b-chain {\n\t\ttype filter hook input priority filter - 1; policy accept;\n\t\ttcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable\n\t\tip saddr { 198.51.100.1,\n\t\t\t   198.51.100.2 } drop\n\t}\n}\n"}
		}, Fail},
		"nft all but some": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{out: "table inet x {\n\tchain i {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tip saddr != 10.0.0.0/8 drop\n\t}\n}\n"}
		}, Pass},
		"iptables one closed port":   {iptables("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 23 -j DROP\n"), Fail},
		"iptables closed for others": {iptables("-P INPUT ACCEPT\n-A INPUT ! -s 10.0.0.0/8 -p tcp -m tcp --dport 22 -j DROP\n"), Fail},
		"iptables broken packets":    {iptables("-P INPUT ACCEPT\n-A INPUT -m conntrack --ctstate INVALID -j DROP\n"), Fail},
		"iptables of Kubernetes": {iptables("-P INPUT ACCEPT\n-A INPUT -j KUBE-FIREWALL\n" +
			`-A KUBE-FIREWALL ! -s 127.0.0.0/8 -d 127.0.0.0/8 -m comment --comment "block incoming localnet connections" -m conntrack ! --ctstate RELATED,ESTABLISHED,DNAT -j DROP` + "\n"), Fail},
		"iptables fail2ban": {iptables("-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A f2b-sshd -s 192.0.2.1/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -j RETURN\n"), Fail},
		"iptables last rule": {iptables("-P INPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n" +
			`-A INPUT -m comment --comment "all the -j ACCEPT others" -j REJECT --reject-with icmp-host-prohibited` + "\n"), Pass},
		"iptables new connections":         {iptables("-P INPUT ACCEPT\n-A INPUT ! -i lo -m conntrack --ctstate NEW -j DROP\n"), Pass},
		"iptables one card":                {iptables("-P INPUT ACCEPT\n-A INPUT -i eth0 -j DROP\n"), Unknown},
		"iptables all in before":           {iptables("-P INPUT DROP\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\n"), Fail},
		"iptables all in through a jump":   {iptables("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j f\n-A f -j DROP\n"), Fail},
		"nft one closed port":              {nft("iif \"lo\" accept\n\t\ttcp dport 23 counter packets 1 bytes 60 drop"), Fail},
		"nft closed for others":            {nft("tcp dport 22 ip saddr != 10.0.0.0/8 drop"), Fail},
		"nft broken packets":               {nft("ct state vmap { established : accept, related : accept, invalid : drop }\n\t\tct state invalid drop"), Fail},
		"nft word in a log line":           {nft("log prefix \"drop \" accept\n\t\ttcp dport 22 accept comment \"no drop\""), Fail},
		"nft last rule":                    {nft("ct state established,related accept\n\t\ttcp dport { 22, 443 } accept\n\t\tlog prefix \"in: \" level info counter packets 9 bytes 9 reject with icmpx admin-prohibited"), Pass},
		"nft one card":                     {nft("iifname \"eth0\" drop"), Unknown},
		"nft rules of Kubernetes":          {nft("ip saddr != 127.0.0.0/8 ip daddr 127.0.0.0/8 ct state ! established,related counter packets 0 bytes 0 drop"), Fail},
		"iptables docker":                  {iptables("-P INPUT ACCEPT\n-P FORWARD DROP\n-A FORWARD -j DROP\n"), Fail},
		"iptables broken and new":          {iptables("-P INPUT ACCEPT\n-A INPUT -m state --state INVALID,NEW -j DROP\n"), Pass},
		"iptables return at the end":       {iptables("-P INPUT DROP\n-A INPUT -j RETURN\n"), Pass},
		"iptables open chain":              {iptables("-P INPUT DROP\n-A INPUT -j f\n-A f -j ACCEPT\n"), Fail},
		"iptables all states":              {iptables("-P INPUT DROP\n-A INPUT -m state --state NEW,RELATED,ESTABLISHED -j ACCEPT\n"), Fail},
		"iptables open card":               {iptables("-P INPUT DROP\n-A INPUT -i eth0 -j ACCEPT\n"), Unknown},
		"iptables open protocols":          {iptables("-P INPUT DROP\n-A INPUT -p tcp -j ACCEPT\n-A INPUT -p udp -j ACCEPT\n"), Unknown},
		"iptables usual server":            {iptables("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -i docker0 -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"), Pass},
		"iptables all but TCP":             {iptables("-P INPUT ACCEPT\n-A INPUT ! -p tcp -j DROP\n"), Unknown},
		"iptables all but a card":          {iptables("-P INPUT ACCEPT\n-A INPUT ! -i eth0 -j DROP\n"), Unknown},
		"iptables for others":              {iptables("-P INPUT ACCEPT\n-A INPUT -m addrtype ! --dst-type LOCAL -j DROP\n"), Fail},
		"nft broken and new":               {nft("ct state invalid,new drop"), Pass},
		"nft named counter":                {nft("counter name \"dropped\" drop"), Pass},
		"nft all but a port":               {nft("udp dport != 53 drop"), Unknown},
		"nft all but a card":               {nft("iifname != \"eth0\" drop"), Unknown},
		"nft all of IPv4":                  {nft("meta nfproto ipv4 drop"), Pass},
		"nft odd packets":                  {nft("ip ttl != 255 drop"), Fail},
		"nft new in a map":                 {nft("ct state vmap { established : accept, new : jump n }\n\t}\n\tchain n {\n\t\ttcp dport 22 accept\n\t\tdrop"), Pass},
		"nft card in a map":                {nft("iifname vmap { \"lo\" : accept, \"eth0\" : drop }"), Unknown},
		"nft every sender let in":          {nftDrop("ip saddr 0.0.0.0/0 accept"), Fail},
		"nft every port let in":            {nftDrop("tcp dport 1-65535 accept"), Unknown},
		"nft every port in two parts":      {nftDrop("tcp dport { 0-1023, 1024-65535 } accept"), Unknown},
		"nft a few ports let in":           {nftDrop("tcp dport { 22, 80, 443, 8000-8100 } accept"), Pass},
		"nft its own address let in":       {nftDrop("ip daddr 203.0.113.5 accept"), Unknown},
		"nft messages to all let in":       {nftDrop("ip daddr 224.0.0.251 udp dport 5353 accept\n\t\tip daddr 224.0.0.0/4 accept"), Pass},
		"nft a card goes round the drop":   {nft("iifname \"eth0\" return\n\t\tdrop"), Unknown},
		"nft a card of its own goes round": {nft("iifname \"docker0\" return\n\t\tdrop"), Pass},
		"nft a bracket in a comment":       {nft("tcp dport 22 accept comment \"open {ssh\"\n\t\tdrop"), Pass},
		"nft open after such a comment":    {nftDrop("tcp dport 22 accept comment \"open {ssh\"\n\t\taccept"), Fail},
		"iptables every port let in":       {iptables("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 1:65535 -j ACCEPT\n"), Unknown},
		"iptables its own address let in":  {iptables("-P INPUT DROP\n-A INPUT -d 203.0.113.5/32 -j ACCEPT\n"), Unknown},
		"iptables all but its own address": {iptables("-P INPUT ACCEPT\n-A INPUT ! -d 203.0.113.5/32 -j DROP\n"), Unknown},
		"nft all but its own address":      {nft("ip daddr != 203.0.113.5 drop"), Unknown},
		"iptables most ports let in":       {iptables("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 1024:65535 -j ACCEPT\n-A INPUT -p udp -m udp --dport 1024:65535 -j ACCEPT\n"), Unknown},
		"iptables ports in two rules":      {iptables("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 1:32767 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 32768:65535 -j ACCEPT\n"), Unknown},
		"iptables ports for calls":         {iptables("-P INPUT DROP\n-A INPUT -p udp -m udp --dport 10000:20000 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 30000:32767 -j ACCEPT\n"), Pass},
		"iptables outside bridge let in":   {iptables("-P INPUT DROP\n-A INPUT -i br-ex -j ACCEPT\n"), Unknown},
		"iptables bridge of Docker let in": {iptables("-P INPUT DROP\n-A INPUT -i br-0123456789ab -j ACCEPT\n"), Pass},
		"iptables goto does not come back": {iptables("-P INPUT ACCEPT\n-N f\n-A INPUT -g f\n-A INPUT -j DROP\n"), Fail},
		"iptables goto that drops":         {iptables("-P INPUT ACCEPT\n-N f\n-A INPUT -g f\n-A f -j DROP\n"), Pass},
		"nft goto does not come back":      {nft("goto n\n\t\tdrop\n\t}\n\tchain n {\n\t\ttcp dport 22 accept"), Fail},
		"nft its own address by type":      {nftDrop("fib daddr type local accept"), Fail},
		"nft own address by type, closed":  {nft("fib daddr type local drop"), Pass},
		"nft every packet for it let in":   {nftDrop("meta pkttype host accept"), Fail},
		"nft all of IPv4 let in":           {nftDrop("meta protocol ip accept"), Fail},
		"nft half of the addresses":        {nftDrop("ip saddr { 0.0.0.0/1, 128.0.0.0/1 } accept"), Unknown},
		"nft a high limit let in":          {nftDrop("limit rate 1000/second accept"), Unknown},
		"iptables a high limit let in":     {iptables("-P INPUT DROP\n-A INPUT -m limit --limit 1000/sec -j ACCEPT\n"), Unknown},
		"nft ping with a limit":            {nftDrop("icmp type echo-request limit rate 5/second accept\n\t\tip protocol icmp accept\n\t\tct status dnat accept\n\t\ttcp dport 22 limit rate 9/minute accept\n\t\tip saddr @trusted accept"), Pass},
		"iptables a card goes round":       {iptables("-P INPUT ACCEPT\n-A INPUT -i eth0 -j RETURN\n-A INPUT -j DROP\n"), Unknown},
		"iptables a card goes round below": {iptables("-P INPUT ACCEPT\n-A INPUT -j f\n-A f -i eth0 -j RETURN\n-A f -j DROP\n"), Unknown},
		"iptables but is stopped later":    {iptables("-P INPUT ACCEPT\n-A INPUT -j f\n-A INPUT -j DROP\n-A f -i eth0 -j RETURN\n-A f -j DROP\n"), Pass},
		"iptables but the policy drops":    {iptables("-P INPUT DROP\n-A INPUT -j f\n-A f -i eth0 -j RETURN\n-A f -j DROP\n"), Pass},
		"IPv4 rules and a tunnel with IPv6": {func(f *fake) {
			iptables("-P INPUT DROP\n")(f)
			f.files["/proc/net/if_inet6"] = "fd7a115ca1e000000000000000000001 05 80 00 80 tailscale0\nfd000000000000000000000000000001 04 40 00 80  docker0\n"
		}, Pass},
		"nft other tables": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{out: "table arp a {\n\tchain i {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\ntable bridge b {\n\tchain i {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n"}
		}, Fail},
		"IPv4 rules without IPv6": {iptables("-P INPUT DROP\n"), Pass},
		"IPv4 rules with a local IPv6 address": {func(f *fake) {
			iptables("-P INPUT DROP\n")(f)
			f.files["/proc/net/if_inet6"] = "00000000000000000000000000000001 01 80 10 80       lo\nfe80000000000000000000000000abcd 02 40 20 80     eth0\n"
		}, Pass},
		"IPv4 rules with a public IPv6 address": {func(f *fake) {
			iptables("-P INPUT DROP\n")(f)
			f.files["/proc/net/if_inet6"] = "20010db8000000000000000000000001 02 40 00 80     eth0\n"
		}, Fail},
		"rules for both": {func(f *fake) {
			iptables("-P INPUT DROP\n")(f)
			f.metas["/usr/sbin/ip6tables"] = root(0o755)
			f.runs["/usr/sbin/ip6tables -S"] = answer{out: "-P INPUT DROP\n-A INPUT -p ipv6-icmp -j ACCEPT\n"}
			f.files["/proc/net/if_inet6"] = "20010db8000000000000000000000001 02 40 00 80     eth0\n"
		}, Pass},
		"nft one sender for IPv4 only": {func(f *fake) {
			nft("ip saddr != 10.0.0.0/8 drop")(f)
			f.files["/proc/net/if_inet6"] = "20010db8000000000000000000000001 02 40 00 80     eth0\n"
		}, Fail},
		"nft no rights": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{out: "Operation not permitted", exit: 1}
		}, Unknown},
		"firewalld": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{exit: 1}
			f.runs["/usr/bin/systemctl is-active firewalld"] = answer{out: "active\n"}
		}, Pass},
		"ufw": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{exit: 1}
			f.files["/etc/ufw/ufw.conf"] = "ENABLED=yes\n"
			f.runs["/usr/bin/systemctl is-active ufw"] = answer{out: "active\n"}
		}, Pass},
		"ufw enabled but stopped": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{}
			f.files["/etc/ufw/ufw.conf"] = "ENABLED=yes\n"
			f.runs["/usr/bin/systemctl is-active ufw"] = answer{out: "inactive\n", exit: 3}
		}, Fail},
		"slow tool": {func(f *fake) {
			f.runs["/usr/sbin/nft list ruleset"] = answer{err: errors.New("nft did not finish in time")}
		}, Unknown},
		"nothing": {func(f *fake) { delete(f.metas, "/usr/sbin/nft") }, Fail},
	} {
		if r := firewallOf(c.change); r.Status != c.want {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestOtherSystems(t *testing.T) {
	f := linuxGood()
	f.files["/etc/os-release"] = "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"
	f.files["/etc/dnf/automatic.conf"] = "[commands]\napply_updates = no\n"
	f.runs["/usr/bin/systemctl is-enabled dnf-automatic.timer"] = answer{out: "enabled\n"}
	if r := results(f)["auto-updates"]; r.Status != Fail {
		t.Errorf("download only: %+v", r)
	}
	f.files["/etc/dnf/automatic.conf"] = "[commands]\napply_updates = yes\n"
	if r := results(f)["auto-updates"]; r.Status != Pass {
		t.Errorf("dnf: %+v", r)
	}
	f.files["/etc/os-release"] = "ID=alpine\n"
	if r := results(f)["auto-updates"]; r.Status != Unknown {
		t.Errorf("alpine: %+v", r)
	}

	for name, c := range map[string]struct{ file, text, want string }{
		"copy that apt skips":   {"99local.bak", "APT::Periodic::Unattended-Upgrade \"0\";\n", Pass},
		"nested":                {"99local", "APT {\n Periodic { // off for now\n  Unattended-Upgrade \"0\"; }; };\n", Fail},
		"small letters":         {"99local.conf", "apt::periodic::unattended-upgrade \"0\";\n", Fail},
		"cleared":               {"99local", "#clear APT::Periodic;\n", Fail},
		"all of it off":         {"99local", "APT::Periodic::Enable \"0\";\n", Fail},
		"never":                 {"99local", "APT::Periodic::Unattended-Upgrade \"0d\";\n", Fail},
		"only in a comment":     {"99local", "# APT::Periodic::Unattended-Upgrade \"0\";\n/* APT::Periodic::Unattended-Upgrade \"0\"; */\n", Pass},
		"address with slashes":  {"99local", "Acquire::http::Proxy \"http://proxy.example:3128/\"; APT::Periodic::Unattended-Upgrade \"1\";\n", Pass},
		"list with no end }}; ": {"99local", "}}; APT { Periodic { Unattended-Upgrade", Pass},
	} {
		f = linuxGood()
		f.files["/etc/apt/apt.conf.d/"+c.file] = c.text
		if r := results(f)["auto-updates"]; r.Status != c.want {
			t.Errorf("apt %s: %+v", name, r)
		}
	}

	// A router ignores the setting of a card when all of them together say no.
	f = linuxGood()
	f.files["/proc/sys/net/ipv4/conf/eth0/accept_redirects"] = "1\n"
	f.files["/proc/sys/net/ipv4/conf/eth0/forwarding"] = "1\n"
	if r := results(f)["icmp-redirects"]; r.Status != Pass {
		t.Errorf("router: %+v", r)
	}

	// btrfs on an encrypted volume has no device number of its own.
	f = linuxGood()
	f.files["/proc/self/mountinfo"] = "26 1 0:30 /@ / rw - btrfs /dev/mapper/cryptroot rw\n"
	f.files["/sys/class/block/dm-0/dm/name"] = "cryptroot\n"
	f.files["/sys/class/block/dm-0/dm/uuid"] = "CRYPT-LUKS2-1-cryptroot\n"
	f.metas["/sys/class/block/dm-0"] = root(fs.ModeDir | 0o755)
	if r := results(f)["disk-encryption"]; r.Status != Pass {
		t.Errorf("btrfs: %+v", r)
	}
	f.files["/proc/self/mountinfo"] = "26 1 0:50 / / rw - overlay overlay rw\n"
	if r := results(f)["disk-encryption"]; r.Status != Unknown {
		t.Errorf("container: %+v", r)
	}

	w := windowsGood()
	w.admin = false
	if r := results(w)["disk-encryption"]; r.Status != Unknown || slices.ContainsFunc(w.ran, func(s string) bool { return strings.Contains(s, "manage-bde") }) {
		t.Errorf("without administrator rights: %+v %v", r, w.ran)
	}
	w = windowsGood()
	w.policy.LockoutThreshold = 50
	if r := results(w)["account-lockout"]; r.Status != Fail {
		t.Errorf("late lockout: %+v", r)
	}
	w = windowsGood()
	w.reg[`SOFTWARE\Microsoft\Windows Defender|PassiveMode`] = 1
	w.reg[`SOFTWARE\Microsoft\Windows NT\CurrentVersion|EditionID`] = "Core"
	w.keys[services+"mrxsmb10"] = true
	got := results(w)
	for id, want := range map[string]string{"defender-realtime": Unknown, "credential-guard": Unknown, "smb1": Fail, "rdp-nla": Unknown} {
		if got[id].Status != want {
			t.Errorf("%s: %+v", id, got[id])
		}
	}
}

func TestDetailIsOneShortLine(t *testing.T) {
	f := macGood()
	f.runs["/usr/bin/fdesetup status"] = answer{out: "\x1b[31mstrange\n" + strings.Repeat("x", 5000)}
	r := results(f)["disk-encryption"]
	if r.Status != Unknown || len(r.Detail) > 240 || strings.ContainsAny(r.Detail, "\n\x1b") {
		t.Fatalf("%q", r.Detail)
	}
}

func TestReadBounded(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "big")
	if err := os.WriteFile(name, make([]byte, maxRead+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(name); err == nil {
		t.Error("a file over the limit was read")
	}
	if _, err := readBounded(dir); err == nil {
		t.Error("a folder was read")
	}
}

// The real runner stops at the output limit and needs a full path.
func TestRunProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := runProgram(context.Background(), nil, "sshd", "-T"); err == nil {
		t.Error("a program name without a path was started")
	}
	t.Setenv("HOSTCHECK_HELPER", "1")
	out, exit, err := runProgram(context.Background(), os.Environ(), self, "-test.run=TestHelperProcess", "--", "short")
	if err != nil || exit != 3 || !strings.Contains(out, "hello") {
		t.Errorf("%q %d %v", out, exit, err)
	}
	if _, _, err := runProgram(context.Background(), os.Environ(), self, "-test.run=TestHelperProcess", "--", "long"); err == nil {
		t.Error("output over the limit was accepted")
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("HOSTCHECK_HELPER") != "1" {
		return
	}
	if os.Args[len(os.Args)-1] == "long" {
		os.Stdout.Write(make([]byte, maxRead+10))
		os.Exit(0)
	}
	os.Stdout.WriteString("hello\n")
	os.Exit(3)
}

// The real reader of this system runs through every check without a crash.
func TestThisComputer(t *testing.T) {
	if !Supported(runtime.GOOS) {
		t.Skip("no checks here")
	}
	got := Run(context.Background(), System())
	s := Summarize(got)
	if len(got) != len(checks(runtime.GOOS)) || s.Pass+s.Fail+s.Unknown != len(got) || s.Unknown == len(got) {
		t.Fatalf("%+v", s)
	}
}

func TestIDs(t *testing.T) {
	ids := IDs()
	if !slices.Contains(ids, "disk-encryption") || !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
		t.Fatal(ids)
	}
}

func TestGlobSaysWhenAFolderMayNotBeRead(t *testing.T) {
	dir := t.TempDir()
	for _, pattern := range []string{filepath.Join(dir, "*"), filepath.Join(dir, "missing", "*")} {
		if got, err := glob(pattern); err != nil || len(got) != 0 {
			t.Fatal(pattern, got, err)
		}
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder that this user may not read is needed")
	}
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if _, err := glob(filepath.Join(closed, "*")); !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
}
