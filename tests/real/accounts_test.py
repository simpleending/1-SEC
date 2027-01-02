"""Accounts on Linux: the real useradd, usermod, gpasswd and passwd, read from /var/log/auth.log.

Only for a throwaway machine: it makes accounts, among them a second root account.
"""

import json
import os
import time

from harness import Engine, check, main, note, raw, run, sh

ROW = "ACCOUNTS"
LOG = "/var/log/auth.log"
NAMES = ("osanna", "osben", "osolga", "osservice", "osroot", "osbrief")


def about(kind, name, severity):
    return lambda a: a["type"] == kind and a["severity"] == severity and f'"{name}"' in a["description"]


def clean():
    for name in NAMES:
        sh(f"id {name} > /dev/null 2>&1 && userdel -f -r {name}", ok=False)


def set_password(name):
    secret = os.urandom(12).hex()
    run("passwd", name, input=f"{secret}\n{secret}\n")  # not on a command line, which is printed
    return secret


def test():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() != 0:
        raise RuntimeError("run this as root on a throwaway GitHub machine only")
    sh("command -v rsyslogd || (apt-get update && apt-get install -y rsyslog)")
    note(sh("dpkg-query -W passwd login; getent group sudo docker adm || true"))
    clean()
    sh("groupadd -f docker; useradd -m -s /bin/bash osolga")
    set_password("osolga")
    sh(f"systemctl stop rsyslog syslog.socket; rm -f {LOG}*", ok=False)

    engine = Engine([("auth", LOG)]).start()
    run("systemctl", "start", "rsyslog")
    sh("logger -p auth.info -t onesec-test ready")
    time.sleep(2)
    engine.wait_open()

    # What an administrator and an installer do on an ordinary day.
    sh("useradd --system --no-create-home --shell /usr/sbin/nologin osservice")
    sh("useradd -m -s /bin/bash osben && gpasswd -a osben cdrom && usermod -c 'Ben Example' osben")
    set_password("osben")
    sh("usermod -s /bin/sh osben && usermod -L osben && usermod -U osben && gpasswd -d osben cdrom")
    sh("useradd -m -s /bin/bash osbrief && userdel -r osbrief")
    engine.expect(f"{ROW} new account", "useradd of a person", about("host_account_created", "osben", "LOW"))
    time.sleep(5)
    mine = [a for a in engine.alerts() if any(name in a["description"] for name in NAMES)]
    loud = [f"{a['severity']} {a['type']}: {a['description']}" for a in mine if a["severity"] != "LOW"]
    check(f"{ROW} ordinary work", not loud, f"{len(mine)} alerts about these accounts, want nothing above LOW, got {loud}")
    service = [a["type"] for a in mine if "osservice" in a["description"]]
    check(f"{ROW} account of a program", not service, f"useradd --system with no shell: {service or 'no alert'}")

    # What an attacker does.
    sh("useradd -m -s /bin/bash osanna && usermod -aG sudo osanna")
    engine.expect(f"{ROW} sudo group", "usermod -aG sudo", about("privilege_escalation", "osanna", "HIGH"))
    sh("gpasswd -a osben docker")
    engine.expect(f"{ROW} docker group", "gpasswd -a docker", about("privilege_escalation", "osben", "MEDIUM"))
    sh("useradd -o -u 0 -g 0 -M -s /bin/bash osroot")
    engine.expect(f"{ROW} second root", "useradd -o -u 0", about("second_root_account", "osroot", "HIGH"))
    sh("usermod -s /bin/bash osservice")
    engine.expect(f"{ROW} shell for a program", "usermod -s", about("account_weakened", "osservice", "MEDIUM"))
    secret = set_password("osolga")
    engine.expect(f"{ROW} password", "passwd", about("account_mutation", "osolga", "LOW"))

    done = json.loads(engine.cli("check", "--accounts", "--format", "json"))
    listed = {a["name"]: a for a in done["accounts"]}
    facts = {name: (listed.get(name, {}).get("admin"), bool(listed.get(name, {}).get("password_changed"))) for name in ("osanna", "osroot", "osben", "osolga")}
    check(f"{ROW} review", facts["osanna"][0] is True and facts["osroot"][0] is True and facts["osolga"] == (False, True),
          f"1sec check --accounts (administrator, password date known): {facts}; notes {done['notes']}")
    staff = os.path.join(engine.dir, "staff.csv")
    with open(staff, "w") as f:
        f.write("person,linux,mail\nAnna Example,osanna,anna@corp.example\nOlga Example,OSOLGA,\n")
    done = json.loads(engine.cli("check", "--accounts", "--staff", staff, "--format", "json"))
    listed = {a["name"]: a for a in done["accounts"]}
    facts = {name: (listed[name].get("owner", ""), "no_owner_in_staff_list" in listed[name]["questions"]) for name in ("osanna", "osben", "osroot")}
    check(f"{ROW} staff list", facts == {"osanna": ("Anna Example", False), "osben": ("", True), "osroot": ("", True)}, f"owner, and the question for one: {facts}")
    check(f"{ROW} private", secret not in json.dumps(engine.alerts()), "the new password is in no alert")

    for program in ("useradd", "usermod", "gpasswd", "passwd", "userdel"):
        raw(program, [LOG], program + "[")
    engine.settle()
    clean()


main(test)
