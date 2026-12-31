"""COLLECT-auth: /var/log/auth.log written by a real sshd and real sudo."""

import collections
import os
import pwd
import re
import subprocess
import time

from harness import HOST, Engine, check, file_lines, main, note, raw, run, sh

ROW = "COLLECT-auth"
LOG = "/var/log/auth.log"
USER = "onesectest"


def ssh(user, method="password", key=None):
    env = dict(os.environ, SSH_ASKPASS="/tmp/askpass", SSH_ASKPASS_REQUIRE="force")
    cmd = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "PreferredAuthentications=" + method, "-o", "NumberOfPasswordPrompts=3", "-o", "IdentitiesOnly=yes"]
    if key:
        cmd += ["-i", key]
    subprocess.run(cmd + [f"{user}@127.0.0.1", "true"], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)


def ordinary():
    ssh(USER, "publickey", "/tmp/good")
    sh(f"runuser -u {USER} -- sudo -n /usr/bin/cat /etc/hostname > /dev/null", ok=False)


def shape(line):
    """The kind of a log line, without the time, host, numbers and names."""
    text = re.sub(r"^\S+ \S+ ", "", line.strip())
    text = re.sub(r"\[\d+\]", "", text)
    return re.sub(r"\d+", "N", text)[:110]


def test():
    sh("command -v rsyslogd || (apt-get update && apt-get install -y rsyslog)")
    note(run("sshd", "-V", ok=False).strip() or sh("ssh -V 2>&1"))
    note(sh("sudo -V | head -1; rsyslogd -v | head -1"))
    sh(f"id {USER} || useradd -m -s /bin/bash {USER}; echo '{USER}:{os.urandom(12).hex()}' | chpasswd")
    with open("/tmp/askpass", "w") as f:
        f.write("#!/bin/sh\necho wrong-password\n")
    os.chmod("/tmp/askpass", 0o755)
    sh(f"rm -f /tmp/good*; ssh-keygen -q -t ed25519 -N '' -f /tmp/good; ssh-keygen -q -t ed25519 -N '' -f /tmp/bad; "
       f"install -d -m 700 -o {USER} /home/{USER}/.ssh; install -m 600 -o {USER} /tmp/good.pub /home/{USER}/.ssh/authorized_keys")
    sh("printf 'PasswordAuthentication yes\\nKbdInteractiveAuthentication yes\\nUsePAM yes\\n' > /etc/ssh/sshd_config.d/00-onesec-test.conf")
    sh(f"printf '{USER} ALL=(root) NOPASSWD: /usr/bin/cat\\n' > /etc/sudoers.d/onesec-test; chmod 440 /etc/sudoers.d/onesec-test")
    sh("systemctl restart ssh")
    sh(f"systemctl stop rsyslog syslog.socket; rm -f {LOG}*", ok=False)

    engine = Engine([("auth", LOG)]).start()
    run("systemctl", "start", "rsyslog")
    sh("logger -p auth.info -t onesec-test ready")
    time.sleep(2)
    engine.wait_open()

    if not engine.quiet(f"{ROW} quiet", 60, ordinary):
        raw("sudo without a terminal", [LOG], "sudo:", "COMMAND=/usr/bin/cat /etc/hostname")

    sh(f"runuser -u {USER} -- sudo /usr/bin/cat /etc/shadow > /dev/null")
    used = engine.expect(f"{ROW} sudo alert", "a real sudo command",
                         lambda a: a["title"] == "Privilege Escalation Detected" and "/usr/bin/cat /etc/shadow" in a["description"])
    if used:
        # A command sudo ran must not read as refused. GitHub's log hides "PWD=...".
        text = used[0]["description"]
        if not check(f"{ROW} sudo names", f'"{USER}"' in text and 'action "sudo"' in text,
                     f"a command that sudo ran without a terminal is reported as {used[0]['severity']}: " +
                     text.replace("PWD=", "working folder ")):
            raw("that command", [LOG], "sudo:", "COMMAND=/usr/bin/cat /etc/shadow")
    sh(f"runuser -u {USER} -- script -qec 'sudo /usr/bin/cat /etc/group' /dev/null > /dev/null")
    engine.expect(f"{ROW} sudo with a terminal", "the same from a terminal reads as sudo, LOW",
                  lambda a: a["severity"] == "LOW" and 'action "sudo" on "/usr/bin/cat /etc/group"' in a["description"])
    for line in open(LOG, errors="replace").read().splitlines():
        if "COMMAND=" in line:
            note("sudo wrote: " + line.replace("PWD=", "working folder "))
            break
    for _ in range(5):
        ssh(USER)
    brute = engine.expect(f"{ROW} guessing alert", "failed sshd passwords",
                          lambda a: a["title"] == "Brute Force Attack Detected" and "127.0.0.1" in a["description"])
    ssh("nosuchuser")

    run("logrotate", "-f", "/etc/logrotate.conf")
    time.sleep(3)
    sh(f"runuser -u {USER} -- sudo /usr/bin/cat /etc/gshadow > /dev/null")
    engine.expect(f"{ROW} after rotation", "sudo after logrotate",
                  lambda a: a["title"] == "Privilege Escalation Detected" and "/etc/gshadow" in a["description"])

    run("systemctl", "restart", "rsyslog")
    run("systemctl", "restart", "ssh")
    time.sleep(3)
    sh(f"runuser -u {USER} -- sudo /usr/bin/cat /etc/sudoers > /dev/null")
    engine.expect(f"{ROW} after restart", "sudo after sshd and rsyslog restarted",
                  lambda a: a["title"] == "Privilege Escalation Detected" and "/etc/sudoers" in a["description"])

    # The other ways a real sshd reports a failure.
    for _ in range(2):
        ssh(USER, "keyboard-interactive")
        ssh(USER, "publickey", "/tmp/bad")
    engine.settle()

    lines = []
    for path in (LOG + ".1", LOG):
        lines += open(path, errors="replace").read().splitlines()
    note("shapes of the lines written:")
    for text, count in collections.Counter(map(shape, lines)).most_common(45):
        note(f"{count:4} {text}")
    engine.account(ROW, file_lines(LOG + "*"))
    if engine.rows()[0].get("unconfirmed_lines"):
        raw("an ordinary line counted as not understood", [LOG + "*"], "systemd-logind", "New session")
        raw("another", [LOG + "*"], "sshd-session", "Disconnected from user")
    rows = engine.rows()[0]
    check(f"{ROW} reader health", rows["reader_state"] == "fresh",
          f"after ordinary and test activity the reader reports {rows['reader_state']}/{rows['reason']}")
    sh("rm -f /etc/sudoers.d/onesec-test /etc/ssh/sshd_config.d/00-onesec-test.conf; systemctl restart ssh")


main(test)
