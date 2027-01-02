"""Programs that search a web site for holes, and ordinary readers, in the logs of real servers.

  linux    nginx and HAProxy, with nikto, ffuf, linkchecker and wget from the
           packages of Ubuntu. Each visitor has a network and an address of its own.
  windows  IIS, with a list of requests from curl

The site is the manual of Python. Needs: root or administrator, a throwaway
computer, ONESEC_BIN.
"""
import collections
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time

from lib import Engine, check, run_row, sh, wait

ROW = "WEB-LOGS"
HOME = "93.184.20.1"  # only on the bridge of this computer
VISITORS = {name: f"93.184.20.{i}" for i, name in enumerate(("reader", "checker", "nikto", "ffuf", "curl", "scraper"), 10)}
SITE = "/usr/share/doc/python3.12/html"
MODULES = {"injection_shield": {}, "api_fortress": {}, "network_guardian": {}}
NGINX = f"""
server {{ listen {HOME}:80; root {SITE}; location = /metrics {{ stub_status; }} location = /actuator/env {{ default_type application/json; return 200 '{{"activeProfiles":["prod"],"propertySources":[]}}'; }} location = /server-status {{ return 403; }} }}
server {{ listen 127.0.0.1:8081; access_log off; root {SITE}; error_page 405 =200 $uri; }}
"""
HAPROXY = f"""
frontend shop
    bind {HOME}:8080
    mode http
    option httplog
    log global
    capture request header User-Agent len 120
    default_backend site
backend site
    mode http
    server one 127.0.0.1:8081
"""
# Method, address, more words for curl. The last one is an attack.
REQUESTS = [
    ("GET", "/index.html", []), ("GET", "/library/json.html?highlight=load&x=1", []), ("GET", "/missing%20page.html", []), ("HEAD", "/tutorial/index.html", ["-I"]),
    ("GET", "/search.html?q=%C3%A4pfel", []), ("GET", "/library/", []), ("GET", "/library/os.html", ["-A", 'A "quoted" browser | with {signs}']),
    ("GET", "/files?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", []),
]


def visit(name, *command, timeout=900, ok=True):
    done = subprocess.run(["ip", "netns", "exec", name, *command], capture_output=True, text=True, errors="replace", timeout=timeout)
    if ok and done.returncode:
        raise RuntimeError(f"{' '.join(command)}: {done.returncode} {(done.stdout + done.stderr)[-1500:]}")
    return done


def networks():
    sh("ip", "link", "add", "road", "type", "bridge")
    sh("ip", "addr", "add", HOME + "/24", "dev", "road")
    sh("ip", "link", "set", "road", "up")
    for name, address in VISITORS.items():
        sh("ip", "netns", "add", name)
        sh("ip", "link", "add", "v-" + name, "type", "veth", "peer", "name", "eth0", "netns", name)
        sh("ip", "link", "set", "v-" + name, "master", "road", "up")
        for words in (("addr", "add", address + "/24", "dev", "eth0"), ("link", "set", "eth0", "up"), ("link", "set", "lo", "up")):
            sh("ip", "-n", name, *words)


def of(engine, address):
    return [a for a in engine.alerts() if (a.get("metadata") or {}).get("source_ip") == address or address in a["description"]]


def told(rows):
    return dict(collections.Counter(f"{a['severity']} {a['type']}: {a['title']}" for a in rows))


def lines(path, address):
    with open(path, errors="replace") as f:
        return [line for line in f if address in line]


def settle(engine, path):
    """Wait until the engine has read the log to its end."""
    with open(path, errors="replace") as f:
        written = sum(1 for _ in f)
    count = lambda: engine.get("/api/v1/status")["file_source_coverage"]["rows"][0].get("lines") or 0  # nginx is the first source
    if not wait(lambda: count() >= written, 180):
        raise RuntimeError(f"the engine read {count()} of {written} lines")
    last = -1
    while last != (last := len(engine.alerts())):
        time.sleep(4)


def compare(engine, address, port, run, what, written=lambda target: target):
    """Every request of curl is one event with the same method, address and status."""
    sent = []
    for method, target, more in REQUESTS:
        status = run("curl", "-sS", "-o", os.devnull, "-w", "%{http_code}", "--path-as-is", *more, f"http://{HOME if os.name != 'nt' else '127.0.0.1'}:{port}{target}").stdout.strip()
        sent.append((method, written(target), status))

    def events():
        rows = [e for e in engine.get("/api/v1/events?limit=1000&ip=" + address).get("events") or [] if e["type"] == "http_request"]
        return sorted((e["details"]["method"], e["details"]["path"], str(e["details"]["status_code"])) for e in rows)
    got = wait(lambda: (lambda rows: rows if len(rows) >= len(sent) else None)(events()), 120) or events()
    check(ROW, got == sorted(sent) and len({s for _, _, s in sent}) >= 2, f"{what}: {len(got)} events for {len(sent)} requests; only curl: {[s for s in sent if s not in got]}, only the log: {[g for g in got if g not in sent]}")
    rows = wait(lambda: of(engine, address), 20) or []
    check(ROW, len(rows) == 1 and rows[0]["module"] == "injection_shield", f"{what}: one alert for the one attack, with the address of the visitor: {told(rows)}")


def linux():
    networks()
    with open("/etc/nginx/conf.d/manual.conf", "w") as f:
        f.write(NGINX)
    with open("/etc/haproxy/haproxy.cfg", "a") as f:
        f.write(HAPROXY)
    for name in ("rsyslog", "nginx", "haproxy"):
        sh("systemctl", "restart", name)
    print("    ", sh("nginx", "-v").stderr.strip(), "|", sh("haproxy", "-v").stdout.splitlines()[0], flush=True)
    web, balancer = "/var/log/nginx/access.log", "/var/log/haproxy.log"
    for path in (web, balancer):
        open(path, "a").close()
        os.truncate(path, 0)
    with Engine(MODULES, {"collectors": {"enabled": True, "sources": [{"type": "nginx", "log_path": web, "tag": "nginx"}, {"type": "haproxy", "log_path": balancer, "tag": "haproxy"}]}}) as engine:
        time.sleep(3)
        box = tempfile.mkdtemp()
        os.chmod(box, 0o777)  # linkchecker gives up the rights of root
        # Readers: a mirror of the whole manual, and a check of all its links.
        visit("reader", "wget", "-q", "-w", "0.03", "-r", "-l", "3", "--no-parent", "-P", tempfile.mkdtemp(), f"http://{HOME}/index.html", ok=False)
        done = visit("checker", "env", "HOME=" + box, "linkchecker", "--no-status", "-r", "3", f"http://{HOME}/index.html", ok=False)
        print("    ", (done.stdout + done.stderr).strip()[-500:], flush=True)
        settle(engine, web)
        for name in ("reader", "checker"):
            rows, asked = of(engine, VISITORS[name]), len(lines(web, VISITORS[name]))
            check(ROW, asked > 300 and not rows, f"{name}: {asked} requests, {told(rows)}")

        # HAProxy, against the list of curl.
        compare(engine, VISITORS["curl"], 8080, lambda *c: visit("curl", *c), "HAProxy")

        # Two programs that search for holes, as they come.
        words = "/usr/share/dirb/wordlists/common.txt"
        visit("ffuf", "ffuf", "-s", "-w", words, "-u", f"http://{HOME}/FUZZ", ok=False)
        visit("nikto", "nikto", "-h", f"http://{HOME}/", "-ask", "no", "-nointeractive", "-maxtime", "600", ok=False)
        settle(engine, web)
        for name, most in (("ffuf", 8), ("nikto", 40)):
            rows, asked = of(engine, VISITORS[name]), len(lines(web, VISITORS[name]))
            print(f"     {name}: {json.dumps(told(rows), indent=1)}", flush=True)
            searching = [a for a in rows if a["type"] == "web_probing" and a["severity"] == "HIGH"]
            check(ROW, asked > 1000 and len(searching) == 1, f"{name}: {asked} requests, one alert that somebody searches for pages: {[a['description'][:200] for a in searching]}")
            check(ROW, len(rows) <= most, f"{name}: {len(rows)} alerts in all for {asked} requests")
        # The same again tells nothing new.
        before = len(engine.alerts())
        visit("ffuf", "ffuf", "-s", "-w", words, "-u", f"http://{HOME}/FUZZ", ok=False)
        settle(engine, web)
        check(ROW, len(engine.alerts()) - before <= 1, f"the same search again: {len(engine.alerts()) - before} more alerts")

        # Open pages for the people who run a server.
        for _ in range(30):
            for page in ("/metrics", "/actuator/env", "/server-status", "/actuator/heapdump", "/environment"):
                visit("scraper", "curl", "-s", "-o", os.devnull, f"http://{HOME}{page}")
        settle(engine, web)
        rows = [a for a in engine.alerts("api_fortress") if a["type"] == "security_misconfiguration"]
        pages = collections.Counter(re.search(r"(?:GET|HEAD) (\S+) answered", a["description"])[1] for a in rows if "answered" in a["description"])
        check(ROW, pages.get("/metrics") == 1 and pages.get("/actuator/env") == 1 and len(pages) == 2, f"one alert for each of the two open pages, none for a refused or missing one: {dict(pages)}")
        check(ROW, {a["severity"] for a in rows if "/actuator/env" in a["description"]} == {"HIGH"}, f"the one with settings is high: {told(rows)}")


def windows():
    def ps(command):
        return sh("powershell", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + command).stdout.strip()
    print(ps("Install-WindowsFeature Web-Server | Format-List Success, RestartNeeded; Import-Module WebAdministration; Start-Service W3SVC; (Get-Item C:\\Windows\\System32\\inetsrv\\inetinfo.exe -ErrorAction SilentlyContinue).VersionInfo.ProductVersion"), flush=True)
    root = r"C:\inetpub\wwwroot"
    for page in ("index.html", "tutorial/index.html", "library/json.html", "library/os.html", "search.html", "library/index.html"):
        os.makedirs(os.path.dirname(os.path.join(root, page)), exist_ok=True)
        with open(os.path.join(root, page), "w") as f:
            f.write("<h1>Hello</h1>")
    sh("curl", "-sS", "-o", os.devnull, "http://127.0.0.1/index.html")
    flush = lambda: sh("netsh", "http", "flush", "logbuffer", check_exit=False)
    flush()
    found = wait(lambda: glob.glob(r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log"), 90)
    if not found:
        raise RuntimeError("IIS wrote no log")
    with Engine(MODULES, {"collectors": {"enabled": True, "sources": [{"type": "iis", "log_path": r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log", "tag": "iis"}]}}) as engine:
        time.sleep(3)

        def run(*command):
            done = sh(*command)
            flush()
            return done
        # IIS writes the path decoded, with a plus in place of a space. The question after it stays as it came.
        compare(engine, "127.0.0.1", 80, run, "IIS", lambda target: target.replace("%20page", "+page"))


run_row(ROW, windows if sys.argv[1:] == ["windows"] else linux)
