"""Changes real settings on a throwaway GitHub machine and checks that
`1sec check --host` notices each change and its reversal. Never run this on a
computer that anyone uses: it weakens settings for a moment.

usage: python check_host_real.py <path to 1sec>
"""
import json
import os
import subprocess
import sys

BINARY = os.path.abspath(sys.argv[1])
SYSTEM = {"linux": "linux", "darwin": "darwin", "win32": "windows"}[sys.platform]
problems = []


def shell(command, must=True, wait=120):
    done = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=wait)
    if must and done.returncode:
        raise SystemExit(f"setup failed: {command}\n{done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def check():
    command = [BINARY, "check", "--host", "--json"]
    if SYSTEM != "windows":
        command = ["sudo", "-n"] + command
    done = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if done.returncode not in (0, 1):
        raise SystemExit(f"check ended with {done.returncode}: {done.stdout}{done.stderr}")
    reply = json.loads(done.stdout)
    results = reply["checks"]
    failed = any(r["status"] == "fail" for r in results)
    if failed != (done.returncode == 1):
        problems.append(f"exit code {done.returncode} does not match the results")
    return {r["id"]: r for r in results}


def expect(when, results, **wanted):
    for name, status in wanted.items():
        got = results[name.replace("_", "-")]
        mark = "ok  " if got["status"] == status else "BAD "
        print(f"{mark} {when}: {got['id']} is {got['status']} ({got['detail']})")
        if got["status"] != status:
            problems.append(f"{when}: {got['id']} is {got['status']}, expected {status}")


# Every entry: what to run to weaken, to repair, and the checks that must follow.
REDIRECTS = "for f in /proc/sys/net/ipv4/conf/*/accept_redirects; do echo {} > $f; done; echo 0 > /proc/sys/net/ipv4/conf/all/accept_redirects"
LINUX = [
    # Routing is off on a plain server, and then one network card is enough to accept them.
    ("sysctl -w net.ipv4.ip_forward=0 kernel.yama.ptrace_scope=0 fs.suid_dumpable=1 kernel.dmesg_restrict=0; " + REDIRECTS.format(1),
     "sysctl -w kernel.yama.ptrace_scope=1 fs.suid_dumpable=0 kernel.dmesg_restrict=1; " + REDIRECTS.format(0),
     ["ptrace_scope", "setuid_core_dumps", "icmp_redirects", "kernel_log"]),
    ("sysctl -w net.ipv4.tcp_syncookies=0 net.ipv4.conf.all.accept_source_route=1 fs.protected_symlinks=0 kernel.randomize_va_space=1 kernel.kptr_restrict=0",
     "sysctl -w net.ipv4.tcp_syncookies=1 net.ipv4.conf.all.accept_source_route=0 fs.protected_symlinks=1 kernel.randomize_va_space=2 kernel.kptr_restrict=1",
     ["syn_cookies", "source_routing", "link_protection", "aslr", "kernel_pointers"]),
    ("chmod 666 /etc/group && chmod 644 /etc/shadow && chmod 666 /etc/crontab && chmod 666 /etc/passwd",
     "chmod 644 /etc/group && chmod 640 /etc/shadow && chmod 600 /etc/crontab && chmod 644 /etc/passwd",
     ["group_permissions", "shadow_permissions", "crontab_permissions", "passwd_permissions"]),
    ("useradd -M trialuser && usermod -p '' trialuser && useradd -M -o -u 0 trialroot",
     "userdel -f trialroot; userdel -f trialuser",
     ["empty_passwords", "root_accounts"]),
    ("printf 'PermitRootLogin yes\\nPasswordAuthentication yes\\nPermitEmptyPasswords yes\\nMaxAuthTries 9\\nX11Forwarding yes\\nLoginGraceTime 0\\n' > /etc/ssh/sshd_config.d/00-trial.conf",
     "printf 'PermitRootLogin no\\nPasswordAuthentication no\\nPermitEmptyPasswords no\\nMaxAuthTries 3\\nX11Forwarding no\\nLoginGraceTime 60\\n' > /etc/ssh/sshd_config.d/00-trial.conf",
     ["ssh_root_login", "ssh_password_auth", "ssh_empty_passwords", "ssh_max_auth_tries", "ssh_x11_forwarding", "ssh_login_grace"]),
    ("chmod o+w /usr/local/bin", "chmod o-w /usr/local/bin", ["path_writable"]),
    ("systemctl stop chrony chronyd systemd-timesyncd 2>/dev/null; true", "systemctl start chrony", ["time_sync"]),
    ("systemctl stop auditd", "systemctl start auditd", ["audit_daemon"]),
    ("chmod 666 /var/run/docker.sock", "chmod 660 /var/run/docker.sock", ["docker_socket"]),
    ("ufw --force disable; nft flush ruleset; iptables -P INPUT ACCEPT; iptables -F INPUT; iptables -I INPUT -s 203.0.113.5 -j DROP", "ufw --force enable", ["firewall"]),
    ("mount -o remount,exec /dev/shm", "mount -o remount,noexec,nosuid,nodev /dev/shm", ["shm_mount"]),
    ("printf 'APT::Periodic::Unattended-Upgrade \"0\";\\n' > /etc/apt/apt.conf.d/99trial",
     "printf 'APT::Periodic::Unattended-Upgrade \"1\";\\n' > /etc/apt/apt.conf.d/99trial && systemctl unmask apt-daily-upgrade.timer && systemctl enable apt-daily-upgrade.timer",
     ["auto_updates"]),
    ("systemd-run --unit=trial-listen python3 -m http.server 6379 --bind 0.0.0.0 && sleep 2", "systemctl stop trial-listen", ["exposed_services"]),
]

FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
MAC = [
    (f"{FIREWALL} --setglobalstate off && {FIREWALL} --setstealthmode off",
     f"{FIREWALL} --setglobalstate on && {FIREWALL} --setstealthmode on", ["firewall", "firewall_stealth"]),
    ("defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool true",
     "defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false", ["guest_account"]),
    ("defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool false",
     "defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true", ["auto_updates"]),
    ("defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser trial",
     "defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser", ["auto_login"]),
    ("chmod 666 /etc/passwd", "chmod 644 /etc/passwd", ["passwd_permissions"]),
    ("dscl . -create /Users/trialroot UniqueID 0", "dscl . -delete /Users/trialroot", ["root_accounts"]),
    ("chmod o+w /usr/local/bin", "chmod o-w /usr/local/bin", ["path_writable"]),
]

REG = r'reg add "HKLM\{}" /v {} /t REG_DWORD /d {} /f'
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
POLICY = r"SOFTWARE\Policies\Microsoft"
WINDOWS = [
    ("netsh advfirewall set allprofiles state off", "netsh advfirewall set allprofiles state on",
     ["firewall", "firewall_domain", "firewall_public"]),
    ("net accounts /minpwlen:4 /lockoutthreshold:0", "net accounts /minpwlen:12 /lockoutthreshold:5",
     ["password_length", "account_lockout"]),
    ("net user guest /active:yes", "net user guest /active:no", ["guest_account"]),
    (REG.format(LSA, "LmCompatibilityLevel", 1), REG.format(LSA, "LmCompatibilityLevel", 5), ["ntlm_level"]),
    (REG.format(LSA, "RunAsPPL", 0), REG.format(LSA, "RunAsPPL", 1), ["lsa_protection"]),
    (REG.format(POLICY + r"\Windows NT\DNSClient", "EnableMulticast", 1),
     REG.format(POLICY + r"\Windows NT\DNSClient", "EnableMulticast", 0), ["llmnr"]),
    (REG.format(POLICY + r"\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 0),
     REG.format(POLICY + r"\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1), ["powershell_logging"]),
    ("sc config wuauserv start= disabled", "sc config wuauserv start= demand && reg delete \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\" /f & exit 0", ["auto_updates"]),
    ("sc config RemoteRegistry start= auto", "sc config RemoteRegistry start= disabled", ["remote_registry"]),
]

plan = {"linux": LINUX, "darwin": MAC, "windows": WINDOWS}[SYSTEM]
prefix = "" if SYSTEM == "windows" else "sudo -n sh -c "


def change(command):
    if SYSTEM == "windows":
        return shell(command)
    quoted = "'" + command.replace("'", "'\"'\"'") + "'"
    return shell(prefix + quoted)


before = check()
print(f"{SYSTEM}: {len(before)} checks on the machine as it came")
for r in before.values():
    print(f"     {r['status']:7} {r['id']}: {r['detail']}")
if SYSTEM == "linux":
    shell("sudo -n apt-get -qq update && sudo -n apt-get -qq install -y auditd chrony ufw unattended-upgrades openssh-server >/dev/null 2>&1", must=False, wait=600)
    shell("sudo -n mkdir -p /run/sshd && sudo -n ssh-keygen -A", must=False)

names = [n for _, _, checks in plan for n in checks]
for weaken, _, _ in plan:
    change(weaken)
expect("after weakening", check(), **{n: "fail" for n in names})
for _, repair, _ in plan:
    change(repair)
expect("after repair", check(), **{n: "pass" for n in names})
if SYSTEM == "linux":  # PAM can still ask for the password when PasswordAuthentication is no
    pam = "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication {}\\nUsePAM yes\\n' > /etc/ssh/sshd_config.d/00-trial.conf"
    for answer, status in (("yes", "fail"), ("no", "pass")):
        change(pam.format(answer))
        expect(f"PAM asks for passwords: {answer}", check(), ssh_password_auth=status)

    # The same rules as the real iptables and nft print them.
    change("ufw --force disable")
    for what, status, rules in (
            ("single iptables drops", "fail", "iptables -A INPUT -p tcp --dport 23 -j DROP; iptables -A INPUT -m conntrack --ctstate INVALID -j DROP; "
             "iptables -A INPUT ! -s 127.0.0.0/8 -d 127.0.0.0/8 -m comment --comment 'block incoming localnet' -m conntrack ! --ctstate RELATED,ESTABLISHED,DNAT -j DROP; "
             "iptables -N f2b-sshd; iptables -A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd; iptables -A f2b-sshd -s 203.0.113.5 -j REJECT; iptables -A f2b-sshd -j RETURN"),
            ("iptables with a last rule", "pass", "iptables -A INPUT -i lo -j ACCEPT; iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; "
             "iptables -A INPUT -p tcp --dport 22 -j ACCEPT; iptables -A INPUT -j LOG --log-prefix 'drop: '; iptables -A INPUT -j REJECT --reject-with icmp-host-prohibited"),
            ("single nft drops", "fail", "nft 'add table inet t; add chain inet t i { type filter hook input priority 0; policy accept; }; add rule inet t i tcp dport 23 drop; "
             "add rule inet t i ct state invalid drop; add rule inet t i ct state vmap { established : accept, invalid : drop }; add rule inet t i ip saddr 203.0.113.5 drop'"),
            ("nft with a last rule", "pass", "nft 'add table inet t; add chain inet t i { type filter hook input priority 0; policy accept; }; add rule inet t i iif lo accept; "
             "add rule inet t i ct state established,related accept; add rule inet t i tcp dport { 22, 443 } accept; "
             "add rule inet t i log prefix \"in: \" counter reject with icmpx type admin-prohibited'")):
        change("nft flush ruleset; iptables -P INPUT ACCEPT; iptables -F; iptables -X; " + rules)
        expect("firewall, " + what, check(), firewall=status)
    change("nft flush ruleset; iptables -F; iptables -X; true")

print(f"{len(names)} settings changed for real both ways")
if problems:
    raise SystemExit("PROBLEMS\n" + "\n".join(problems))
