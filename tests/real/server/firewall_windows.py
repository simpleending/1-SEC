"""A real block in the real Windows firewall.

Usage (elevated, on a CI runner): python firewall_windows.py 1sec.exe

A Windows container on the NAT network plays the other computer. It tries wrong
passwords against this computer's file sharing, Windows writes event 4625 to
the Security log, the engine reads it and blocks with netsh.
"""
import json
import os
import subprocess
import sys
import time

from lib import Engine, check, finish, folder, new_key, note, part, rc, send, sh, wait_for

KEY = new_key()
IMAGE = "mcr.microsoft.com/windows/nanoserver@sha256:" + (
    "c977d4012a88237627951f917efb2e2f4098c952dd9d86b3423838bfa16e279b" if sys.getwindowsversion().build < 26100 else  # Windows Server 2022
    "5e25ac4f0c269f789c99cc3ba1334652d80241656b1159c8b4b38150e6dc5687")
# The attacker needs a Windows file-sharing client, which nanoserver does not have.
SERVER_CORE = "mcr.microsoft.com/windows/servercore@sha256:cc15688f7b59064f06dbeeb79b065a5901bd995842606fd12c9ddf0a029f80ee"


def ps(script, ok=True):
    return sh("powershell", "-NoProfile", "-NonInteractive", "-Command", script, ok=ok, timeout=180).stdout.strip()


def docker(*args, ok=True, timeout=600):
    return sh("docker", *args, ok=ok, timeout=timeout)


def inside(name, *command, user=()):
    return docker("exec", *user, name, *command, ok=False, timeout=90)


def address_of(name):
    return docker("inspect", "-f", "{{.NetworkSettings.Networks.nat.IPAddress}}", name).stdout.strip()


def gateway_of(name):
    return docker("inspect", "-f", "{{.NetworkSettings.Networks.nat.Gateway}}", name).stdout.strip()


def reach(name, host, port=8088):
    done = inside(name, "curl.exe", "-s", "-f", "-o", "NUL", "-m", "4", f"http://{host}:{port}/")
    return done.returncode == 0


def rule(ip):
    return rc("netsh", "advfirewall", "firewall", "show", "rule", f"name=1SEC-Block-{ip.replace('.', '-')}") == 0


def profiles():
    return ps("(Get-NetFirewallProfile | ForEach-Object { $_.Name + '=' + $_.Enabled }) -join ' '")


def settings(duration="1h", dry_run=False, allow=()):
    return f"""bus:
  data_dir: "./data/nats"
collectors:
  enabled: true
  sources:
    - type: windows_signins
enforcement:
  enabled: true
  dry_run: {str(dry_run).lower()}
  preset: lax  # observes only, so the block below is the only one and its duration counts
  global_allow_list: {json.dumps(list(allow))}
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


def engine_for(label, **kw):
    return Engine(label, settings(**kw), env={"ONESEC_API_KEY": KEY}).start()


def blocks(engine, address, status="SUCCESS"):
    return [r for r in engine.history()
            if r["action"] == "block_ip" and r["target"] == address and r["status"] == status]


def guess(name, host, attempts=15):
    """Real wrong passwords over SMB; Windows itself records them."""
    admin = ("--user", "ContainerAdministrator")
    started = inside(name, "net", "start", "workstation", user=admin)  # nanoserver does not start it by itself
    note(f"net start workstation in {name}: exit {started.returncode}: {' '.join((started.stdout + started.stderr).split())}")
    for n in range(attempts):
        done = inside(name, "cmd", "/c", f"net use \\\\{host}\\IPC$ wrong-password-{n} /user:rtguess", user=admin)
    return (done.stdout + done.stderr).strip()


def failures(address):
    return int(ps("@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -ErrorAction SilentlyContinue | "
                  f"Where-Object {{ $_.Message -match [regex]::Escape('{address}') }}).Count") or 0)


def report(address):
    for _ in range(15):
        send(KEY, "auth_failure", "wrong password", {"username": "rtguess", "method": "password"}, source_ip=address)


def main():
    with part("C06 Windows setup"):
        note(ps("(Get-CimInstance Win32_OperatingSystem).Caption") + "; firewall profiles as the runner has them: " + profiles())
        for _ in range(12):  # the service of Docker does not always start with the computer
            if docker("version", ok=False).returncode == 0:
                break
            sh("sc.exe", "start", "docker", ok=False)
            time.sleep(10)
        docker("pull", "-q", IMAGE)
        docker("pull", "-q", SERVER_CORE, timeout=600)
        for name, image in (("att", SERVER_CORE), ("friend", IMAGE)):
            docker("run", "-d", "--name", name, image, "ping", "-t", "127.0.0.1")
        ATT, FRIEND = address_of("att"), address_of("friend")
        HOST = gateway_of("att")
        site = folder("site")
        (site / "index.html").write_text("ok")
        subprocess.Popen([sys.executable, "-m", "http.server", "8088", "--bind", "0.0.0.0", "--directory", str(site)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ps("net user rtguess ('Aa1!' + [guid]::NewGuid().ToString().Substring(0,8)) /add")
        for port in (8088, 445):
            ps(f"New-NetFirewallRule -DisplayName rt-{port} -Direction Inbound -Protocol TCP -LocalPort {port} -Action Allow | Out-Null")
        before = wait_for(lambda: reach("att", HOST) and reach("friend", HOST), 90)
        check("WALK-B Windows before", before, f"both containers ({ATT}, {FRIEND}) reach the web server on {HOST}")

    # A runner has the firewall off. A block that cannot work must not be reported as made.
    with part("C06 Windows firewall off"):
        ps("Set-NetFirewallProfile -All -Enabled False")
        engine = engine_for("firewall-off")
        report(ATT)
        wait_for(lambda: blocks(engine, ATT) or blocks(engine, ATT, "FAILED"), 30)
        claimed, served = blocks(engine, ATT), reach("att", HOST)
        status = json.loads(engine.cli("enforce", "status", "--format", "json").stdout)
        check("C06 Windows honest with firewall off", not (claimed and served),
              f"profiles {profiles()}: block_ip recorded {[(r['status'], r.get('effect')) for r in claimed]}, "
              f"yet the blocked address is still served={served}; enforce status says {status.get('blocking_problem', status)}")
        engine.cli("enforce", "undo", ATT, ok=False)

    ps("Set-NetFirewallProfile -All -Enabled True")
    with part("C06 Windows block from the Security log"):
        check("WALK-B Windows firewall on", reach("att", HOST), f"profiles {profiles()}; traffic still flows before any block")
        engine = engine_for("signins")
        said = guess("att", HOST)
        recorded = wait_for(lambda: failures(ATT), 30) or 0
        check("C06 Windows source", recorded >= 10, f"{recorded} events 4625 from {ATT} in the Security log; net use said: {said[:120]}")
        wait_for(lambda: rule(ATT), 45)
        found = [a for a in engine.alerts() if (a.get("metadata") or {}).get("source_ip") == ATT]
        check("C06 Windows alert", found, f"alerts for {ATT}: {sorted({a['title'] for a in found})}")
        check("C06 Windows rule", rule(ATT), ps(f"netsh advfirewall firewall show rule name=1SEC-Block-{ATT.replace('.', '-')}", ok=False))
        stopped, friend = not reach("att", HOST), reach("friend", HOST)
        check("WALK-B Windows blocked", stopped and friend, f"blocked container stopped={stopped}, other container served={friend}")
        done = blocks(engine, ATT)
        check("TRACE-09 Windows record", done and done[0].get("effect") == "rule_present",
              f"history: {[(r['status'], r.get('effect'), r['details']) for r in done]}")
        undo = engine.cli("enforce", "undo", ATT, ok=False)
        served = wait_for(lambda: reach("att", HOST), 20)
        check("RISK-01 Windows undo", undo.returncode == 0 and not rule(ATT) and served,
              f"undo exit {undo.returncode}, rule left={rule(ATT)}, served again={bool(served)}: {(undo.stdout + undo.stderr).strip()}")

    with part("C06 Windows allow list and dry_run"):
        engine = engine_for("allow", allow=[FRIEND])
        report(FRIEND)
        wait_for(lambda: engine.alerts(), 20)
        time.sleep(3)
        check("C06 Windows allow list", engine.alerts() and not rule(FRIEND) and not blocks(engine, FRIEND) and reach("friend", HOST),
              f"allow-listed {FRIEND}: {len(engine.alerts())} alerts, rule={rule(FRIEND)}, served={reach('friend', HOST)}")
        engine.stop()
        engine = engine_for("dry", dry_run=True)
        report(ATT)
        shown = wait_for(lambda: blocks(engine, ATT, "DRY_RUN"), 30)
        check("C06 Windows dry_run", shown and not rule(ATT) and reach("att", HOST),
              f"DRY_RUN records={len(shown or [])}, rule={rule(ATT)}, served={reach('att', HOST)}")

    with part("RISK-01 Windows expiry after kill"):
        engine = engine_for("expiry", duration="60s")
        report(ATT)
        placed = wait_for(lambda: rule(ATT), 30)
        stopped = not reach("att", HOST)
        engine.kill9()
        engine.start()
        gone = wait_for(lambda: not rule(ATT), 90)
        served = wait_for(lambda: reach("att", HOST), 20)
        check("RISK-01 Windows expiry", placed and stopped and gone and served,
              f"60s block placed={bool(placed)}, stopped={stopped}, engine killed and restarted, "
              f"rule after expiry={rule(ATT)}, served={bool(served)}")

    with part("USER Windows"):
        password = "Aa1!" + os.urandom(5).hex()  # net user asks a question above 14 characters
        ps(f"net user rtuser {password} /add")
        def signs_in():
            """A real network logon by Windows: 0 when it works, else the Windows error number."""
            return ps("$t = Add-Type -PassThru -Name Logon -Namespace Rt -MemberDefinition '"
                      "[DllImport(\"advapi32.dll\", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool "
                      "LogonUser(string u, string d, string p, int type, int provider, out System.IntPtr token);'; "
                      "$h = [IntPtr]::Zero; "
                      f"if ($t::LogonUser('rtuser', '.', '{password}', 3, 0, [ref]$h)) {{ 0 }} else "
                      "{ [Runtime.InteropServices.Marshal]::GetLastWin32Error() }")
        valid = lambda: signs_in() == "0"
        before = valid()
        config = settings().replace("enforcement:", "token_vault:\n  enabled: true\nenforcement:") + (
            "    ai_containment:\n      enabled: true\n      min_severity: MEDIUM\n      cooldown_seconds: 1\n"
            "      max_actions_per_min: 10\n      actions:\n        - action: disable_user\n          min_severity: MEDIUM\n")
        engine = Engine("user", config, env={"ONESEC_API_KEY": KEY}).start()
        send(KEY, "oauth_grant", "OAuth consent", {"app_id": "rt-app", "username": "rtuser",
             "scopes": " ".join(f"s{i}" for i in range(12))})
        done = wait_for(lambda: [r for r in engine.history() if r["action"] == "disable_user" and r["status"] == "SUCCESS"], 30)
        after = signs_in()
        active = [l.split()[-1] for l in ps("net user rtuser").splitlines() if l.startswith("Account active")]
        check("USER Windows disable", before and done and after != "0",
              f"logon worked before={before}, after disable_user logon result={after} (1331 = account disabled), "
              f"'net user' says Account active {active}, record {done[0]['details'] if done else engine.history()[-3:]}")
        if done:
            from lib import api
            status, _ = api("POST", f"/api/v1/enforce/rollback/{done[0]['id']}", KEY)
            check("USER Windows undo", status == 202 and valid(), f"rollback HTTP {status}, logon result={signs_in()}")

    finish()


if __name__ == "__main__":
    main()
