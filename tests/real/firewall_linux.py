"""A real sign-in attack leads to a real firewall block, on Linux.

Usage (as root, on a CI runner): firewall_linux.py ./1sec

Three network namespaces play three other computers. A real sshd writes their
wrong passwords to /var/log/auth.log, the engine reads it and blocks with
iptables. A web server on this computer and one in a Docker container show
whether traffic really stops.
"""
import json
import os
import subprocess
import time
from pathlib import Path

from lib import Engine, check, finish, folder, note, part, rc, sh, start_sshd, wait_for

SITE = folder("site")
ACCOUNT, PASSWORD = "rtguess", "Right-Pass-" + os.urandom(6).hex()
# name -> (address of this computer, address of the other computer)
NETS = {"att": ("203.0.113.1", "203.0.113.2"),     # the attacker, a public address
        "friend": ("198.51.100.1", "198.51.100.2"),  # on the allow list
        "lan": ("10.99.0.1", "10.99.0.2")}           # a private network
ATT, FRIEND, LAN = NETS["att"][1], NETS["friend"][1], NETS["lan"][1]
ATT6_HOST, ATT6 = "2001:db8:1::1", "2001:db8:1::2"


def network():
    for name, (here, there) in NETS.items():
        sh("ip", "netns", "add", name)
        sh("ip", "link", "add", f"h-{name}", "type", "veth", "peer", "name", f"n-{name}")
        sh("ip", "link", "set", f"n-{name}", "netns", name)
        sh("ip", "addr", "add", f"{here}/24", "dev", f"h-{name}")
        sh("ip", "link", "set", f"h-{name}", "up")
        inside = ("ip", "netns", "exec", name, "ip")
        sh(*inside, "addr", "add", f"{there}/24", "dev", f"n-{name}")
        sh(*inside, "link", "set", f"n-{name}", "up")
        sh(*inside, "link", "set", "lo", "up")
        sh(*inside, "route", "add", "default", "via", here)
    sh("ip", "addr", "add", f"{ATT6_HOST}/64", "dev", "h-att", "nodad")
    sh("ip", "netns", "exec", "att", "ip", "addr", "add", f"{ATT6}/64", "dev", "n-att", "nodad")


def servers():
    (SITE / "index.html").write_text("ok", "utf-8")
    for bind, port in (("0.0.0.0", "8088"), ("::", "8087")):
        subprocess.Popen(["python3", "-m", "http.server", port, "--bind", bind, "--directory", str(SITE)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # A server published by a container, from an image built here: nothing is downloaded.
    build = folder("image")
    (build / "main.go").write_text(
        'package main\nimport "net/http"\nfunc main() {\n'
        ' http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })\n'
        ' panic(http.ListenAndServe(":80", nil))\n}\n', "utf-8")
    (build / "Dockerfile").write_text('FROM scratch\nCOPY srv /srv\nENTRYPOINT ["/srv"]\n', "utf-8")
    sh("go", "build", "-o", build / "srv", build / "main.go", env=dict(os.environ, CGO_ENABLED="0"), timeout=300)
    sh("docker", "build", "-q", "-t", "rt-web", build, timeout=300)
    sh("docker", "run", "-d", "-p", "8089:80", "--name", "rt-web", "rt-web")


def sshd():
    subprocess.run(["useradd", "-m", "-s", "/bin/bash", ACCOUNT], check=True)
    sh("chpasswd", input=f"{ACCOUNT}:{PASSWORD}\n")
    base = folder("sshd")
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", base / "hostkey")
    addresses = [here for here, _ in NETS.values()] + [ATT6_HOST]
    (base / "sshd_config").write_text(
        "Port 2222\n" + "".join(f"ListenAddress {a}\n" for a in addresses) +
        f"HostKey {base}/hostkey\nPidFile {base}/sshd.pid\nPasswordAuthentication yes\n"
        "KbdInteractiveAuthentication no\nUsePAM yes\nMaxStartups 50:30:100\n", "utf-8")
    start_sshd(base / "sshd_config")
    askpass = base / "askpass"
    askpass.write_text("#!/bin/sh\necho wrong-password\n", "utf-8")
    askpass.chmod(0o755)
    return askpass


def guess(ns, server, askpass, connections=6):
    """Real wrong passwords over SSH, three in each connection."""
    command = ["ip", "netns", "exec", ns, "ssh", "-p", "2222", "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=password",
               "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=3",
               "-o", "ConnectTimeout=3", f"{ACCOUNT}@{server}", "true"]
    env = dict(os.environ, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force")
    running = [subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True) for _ in range(connections)]
    end = time.monotonic() + 40
    for process in running:
        try:
            process.wait(max(1, end - time.monotonic()))
        except subprocess.TimeoutExpired:  # blocked while still guessing
            process.kill()


def reach(ns, url):
    return rc("ip", "netns", "exec", ns, "curl", "-s", "-f", "-o", "/dev/null", "-g", "-m", "3", url) == 0


def traffic(ns):
    """Which of this computer's three services the other computer can use."""
    here = NETS[ns][0]
    return {"web server": reach(ns, f"http://{here}:8088/"),
            "container": reach(ns, f"http://{here}:8089/"),
            "ssh port": rc("ip", "netns", "exec", ns, "python3", "-c",
                           f"import socket; socket.create_connection(('{here}', 2222), 3).recv(4)") == 0}


def rule(address, chain="INPUT"):
    tool = "ip6tables" if ":" in address else "iptables"
    return rc(tool, "-w", "-C", chain, "-s", address, "-j", "DROP") == 0


def rules(address):
    return [chain for chain in ("INPUT", "FORWARD") if rule(address, chain)]


def clean():
    """Each part starts without rules of an earlier part; a stopped engine cannot end its blocks."""
    for address in (ATT, FRIEND, LAN, ATT6):
        tool = "ip6tables" if ":" in address else "iptables"
        for chain in ("INPUT", "FORWARD"):
            while rule(address, chain):
                note(f"removing a rule an earlier part left: {chain} {address}")
                sh(tool, "-w", "-D", chain, "-s", address, "-j", "DROP")


def blocks(engine, address, status="SUCCESS"):
    return [r for r in engine.history()
            if r["action"] == "block_ip" and r["target"] == address and r["status"] == status]


def alerted(engine, address):
    return [a for a in engine.alerts() if (a.get("metadata") or {}).get("source_ip") == address]


def settings(duration="1h", dry_run=False):
    return f"""bus:
  data_dir: "./data/nats"
collectors:
  enabled: true
  sources:
    - type: auth
      log_path: /var/log/auth.log
enforcement:
  enabled: true
  dry_run: {str(dry_run).lower()}
  preset: lax  # observes only, so the block below is the only one and its duration counts
  global_allow_list: ["{FRIEND}"]
  policies:
    auth_fortress:
      enabled: true
      min_severity: HIGH
      cooldown_seconds: 300
      max_actions_per_min: 10
      actions:
        - action: block_ip
          min_severity: HIGH
          params:
            duration: "{duration}"
"""


KEY = {"ONESEC_API_KEY": "rt-" + os.urandom(16).hex()}


def main():
    with part("C06 setup"):
        network()
        servers()
        askpass = sshd()
        note(sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME; uname -r -m; iptables -V; docker -v; "
                            "systemctl is-active rsyslog; ssh -V 2>&1").stdout.replace("\n", "; "))
        before = {ns: wait_for(lambda ns=ns: all(traffic(ns).values()) and traffic(ns), 30) for ns in NETS}
        check("WALK-B before", all(before.values()), f"all three other computers reach web, container and ssh: {before}")

    with part("C06 zero-config block"):
        engine = Engine("zero-config").start()  # no settings at all: the built-in protection
        guess("att", NETS["att"][0], askpass)
        wait_for(lambda: rules(ATT) == ["INPUT", "FORWARD"], 30)
        found = alerted(engine, ATT)
        check("C06 alert", found, f"alerts for {ATT} from real sshd lines: {sorted({a['title'] for a in found})}")
        auth = [line for line in Path('/var/log/auth.log').read_text(errors='replace').splitlines()
                if "Failed password" in line and ATT in line]
        check("C06 source", auth, f"{len(auth)} real 'Failed password' lines from sshd in auth.log")
        check("C06 rule", rules(ATT) == ["INPUT", "FORWARD"], f"iptables DROP for {ATT} in chains {rules(ATT)}")
        nft = [line.strip() for line in sh("nft", "list", "ruleset").stdout.splitlines() if ATT in line]
        check("C06 rule in nft", len(nft) == 2 and all("drop" in line for line in nft), f"nft list ruleset: {nft}")
        during = traffic("att")
        check("WALK-B blocked", not during["web server"] and not during["ssh port"],
              f"from the blocked address after the block: {during}")
        check("WALK-B container", not during["container"], f"Docker-published server reachable from it: {during['container']}")
        other = traffic("friend")
        check("WALK-B others", all(other.values()), f"an address that did nothing still reaches: {other}")
        done = blocks(engine, ATT)
        check("TRACE-09 record", done and done[0].get("effect") == "rule_present",
              f"history: {[(r['status'], r.get('effect'), r['details']) for r in done]}")
        table = engine.cli("enforce", "history", "--limit", "500").stdout
        lines = [" ".join(l.split()) for l in table.splitlines() if ATT in l and "block_ip" in l and "SUCCESS" in l]
        check("TRACE-09 cli", lines, f"1sec enforce history shows the block: {lines[:1]}")

        undo = engine.cli("enforce", "undo", ATT, ok=False)
        check("RISK-01 undo", undo.returncode == 0 and not rules(ATT),
              f"1sec enforce undo exit {undo.returncode}, rules left {rules(ATT)}: {(undo.stdout + undo.stderr).strip()}")
        after = traffic("att")
        check("RISK-01 traffic back", all(after.values()), f"after undo: {after}")
        back = (blocks(engine, ATT) or [{}])[0].get("rollback")
        check("TRACE-09 undo record", back, f"rollback receipt in history: {back}")

        guess("lan", NETS["lan"][0], askpass)
        wait_for(lambda: alerted(engine, LAN), 30)
        time.sleep(3)
        reachable = traffic("lan")
        check("C06 private address", alerted(engine, LAN) and not rules(LAN) and not blocks(engine, LAN)
              and all(reachable.values()),
              f"{LAN} guessed passwords: {len(alerted(engine, LAN))} alerts, rules {rules(LAN)}, reaches {reachable}")

    with part("C06 watch-only"):
        clean()
        engine = Engine("watch-only", args=["--watch-only"]).start()
        guess("att", NETS["att"][0], askpass)
        wait_for(lambda: blocks(engine, ATT, "DRY_RUN"), 30)
        shown, reachable = blocks(engine, ATT, "DRY_RUN"), traffic("att")
        check("C06 watch-only", shown and not rules(ATT) and not blocks(engine, ATT) and all(reachable.values()),
              f"--watch-only: {len(shown)} DRY_RUN block_ip records, rules {rules(ATT)}, reaches {reachable}")

    with part("C06 dry_run setting"):
        clean()
        rules_before = sh("iptables-save").stdout
        engine = Engine("dry-run", settings(dry_run=True), env=KEY).start()
        guess("att", NETS["att"][0], askpass)
        wait_for(lambda: blocks(engine, ATT, "DRY_RUN"), 30)
        shown, reachable = blocks(engine, ATT, "DRY_RUN"), traffic("att")
        plain = lambda text: [l for l in text.splitlines() if l[:1] == "-"]
        unchanged = plain(sh("iptables-save").stdout) == plain(rules_before)
        check("C06 dry_run", shown and unchanged and all(reachable.values()),
              f"dry_run: true: {len(shown)} DRY_RUN records, iptables rules unchanged={unchanged}, reaches {reachable}")

    with part("C06 allow list"):
        clean()
        engine = Engine("allow", settings(), env=KEY).start()
        guess("friend", NETS["friend"][0], askpass)
        wait_for(lambda: alerted(engine, FRIEND), 30)
        time.sleep(3)
        reachable = traffic("friend")
        check("C06 allow list", alerted(engine, FRIEND) and not rules(FRIEND) and not blocks(engine, FRIEND)
              and all(reachable.values()),
              f"allow-listed {FRIEND} guessed passwords: {len(alerted(engine, FRIEND))} alerts, "
              f"rules {rules(FRIEND)}, reaches {reachable}")

    with part("RISK-01 expiry"):
        clean()
        engine = Engine("expiry", settings("90s"), env=KEY).start()
        guess("att", NETS["att"][0], askpass)
        placed = wait_for(lambda: rules(ATT) == ["INPUT", "FORWARD"], 30)
        at = time.monotonic()
        blocked = not any(traffic("att").values())
        check("RISK-01 expiry placed", placed and blocked, f"rule placed={placed}, traffic stopped={blocked}")
        gone = wait_for(lambda: not rules(ATT), 120)
        reachable = traffic("att")
        note("block records: " + str([(r["module"], r["status"], r["details"]) for r in engine.history()
                                      if r["action"] == "block_ip"]))
        check("RISK-01 expiry", placed and gone and all(reachable.values()),
              f"90s block: rules left {rules(ATT)} after {time.monotonic() - at:.0f}s, reaches {reachable}")

    with part("RISK-01 expiry after kill -9"):
        clean()
        engine = Engine("killed", settings("90s"), env=KEY).start()
        guess("att", NETS["att"][0], askpass)
        placed = wait_for(lambda: rules(ATT) == ["INPUT", "FORWARD"], 30)
        engine.kill9()
        check("RISK-01 rule survives kill", placed and rules(ATT) == ["INPUT", "FORWARD"],
              f"after kill -9 of the engine the rules are {rules(ATT)}")
        engine.start()
        gone = wait_for(lambda: not rules(ATT), 120)
        reachable = traffic("att")
        check("RISK-01 expiry after restart", placed and gone and all(reachable.values()),
              f"after a restart the 90s block ended: rules {rules(ATT)}, reaches {reachable}")

    with part("C06 IPv6"):
        clean()
        engine = Engine("ipv6", settings(), env=KEY).start()
        url = f"http://[{ATT6_HOST}]:8087/"
        before = wait_for(lambda: reach("att", url), 20)
        guess("att", ATT6_HOST, askpass)
        placed = wait_for(lambda: rules(ATT6) == ["INPUT", "FORWARD"], 30)
        stopped = not reach("att", url)
        undo = engine.cli("enforce", "undo", ATT6, ok=False)
        again = reach("att", url)
        check("C06 IPv6", before and placed and stopped and undo.returncode == 0 and not rules(ATT6) and again,
              f"{ATT6}: reached before={before}, rule placed={placed}, stopped={stopped}, "
              f"undo exit {undo.returncode}, reaches again={again}")

    finish()


if __name__ == "__main__":
    main()
