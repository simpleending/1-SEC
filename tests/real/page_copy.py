"""A copy of the sign-in page that loads files of the real one.

nginx and Apache serve the real site with the log format "combined". A copy
stands on another port under another name. Headless Chrome visits both from
another computer (a network namespace), so the Referer is what a real browser
sends. The engine follows the two logs.

Needs: root, docker, google-chrome, NGINX_IMAGE, HTTPD_IMAGE, ONESEC_BIN.
"""
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from lib import Engine, check, run_row, sh, wait

if os.environ.get("GITHUB_ACTIONS") != "true":
    sys.exit("This test adds network cards and runs web servers. It runs only on a CI runner.")

ROW = "PAGE-COPY"
WORK = tempfile.mkdtemp(prefix="pages-")
SERVER = "203.0.113.80"
VISITORS = [f"198.51.100.{n}" for n in range(21, 40)]
REAL, SHOP, PARTNER = "login.harborline.example", "www.harborline.example", "partner.example"
PORTS = {"nginx": 8080, "apache": 8090}
COPY = 8800  # and the numbers after it
PAGE = """<!DOCTYPE html><html><head><title>Sign in</title>{policy}<link rel="stylesheet" href="{base}/static/login.css"><script src="{base}/static/login.3fa9.js"></script></head>
<body><img src="{base}/static/logo.png"><form method="post"><input name="user"><input name="password" type="password"></form></body></html>"""


def sites():
    """Folders of the real site, and of the other sites for each web server."""
    real = os.path.join(WORK, "site", "static")
    os.makedirs(real)
    for name, text in (("login.css", "form { margin: 2em }"), ("login.3fa9.js", "window.ready = true"), ("logo.png", "x"), ("shop.css", "b { color: navy }")):
        with open(os.path.join(real, name), "w") as f:
            f.write(text)
    with open(os.path.join(WORK, "site", "index.html"), "w") as f:
        f.write(PAGE.format(base="", policy=""))
    sh("chmod", "-R", "a+rX", WORK)


class Others(http.server.BaseHTTPRequestHandler):
    """All foreign sites. The path says which page is wanted, and for which real server."""

    def do_GET(self):
        _, kind, server = (self.path + "//").split("/")[:3]
        base = f"http://{REAL}:{PORTS.get(server, 1)}"
        text = {"copy": PAGE.format(base=base, policy=""), "hidden": PAGE.format(base=base, policy='<meta name="referrer" content="no-referrer">'),
                "logo": f'<html><body><p>We work with</p><img src="{base}/static/logo.png"></body></html>'}.get(kind, "")
        self.send_response(200 if text else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())

    def log_message(self, *args):
        pass


def network():
    sh("ip", "netns", "add", "visitors")
    sh("ip", "link", "add", "pub0", "type", "veth", "peer", "name", "pub1")
    sh("ip", "link", "set", "pub1", "netns", "visitors")
    sh("ip", "addr", "add", SERVER + "/24", "dev", "pub0")
    sh("ip", "link", "set", "pub0", "up")
    sh("ip", "route", "add", "198.51.100.0/24", "dev", "pub0")
    sh("ip", "netns", "exec", "visitors", "ip", "link", "set", "lo", "up")
    sh("ip", "netns", "exec", "visitors", "ip", "link", "set", "pub1", "up")


def servers():
    logs = {}
    for name in PORTS:
        folder = os.path.join(WORK, "logs-" + name)
        os.makedirs(folder)
        os.chmod(folder, 0o777)
        logs[name] = os.path.join(folder, "access.log")
    with open(os.path.join(WORK, "nginx.conf"), "w") as f:
        f.write(f"events {{}}\nhttp {{\n include mime.types;\n access_log /logs/access.log combined;\n server {{ listen {PORTS['nginx']}; root /site; }}\n}}\n")
    sh("docker", "run", "-d", "--name", "lab-nginx", "--network", "host", "-v", f"{WORK}/nginx.conf:/etc/nginx/nginx.conf:ro", "-v", f"{WORK}/site:/site:ro",
       "-v", f"{WORK}/logs-nginx:/logs", os.environ["NGINX_IMAGE"])
    usual = sh("docker", "run", "--rm", os.environ["HTTPD_IMAGE"], "cat", "/usr/local/apache2/conf/httpd.conf").stdout
    if '%{Referer}i' not in usual or "\" combined" not in usual:
        raise RuntimeError("the usual settings of Apache have no format combined")
    with open(os.path.join(WORK, "httpd.conf"), "w") as f:
        f.write(usual.replace("Listen 80\n", f"Listen {PORTS['apache']}\n") + "\nCustomLog /logs/access.log combined\n")
    sh("docker", "run", "-d", "--name", "lab-apache", "--network", "host", "-v", f"{WORK}/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro",
       "-v", f"{WORK}/site:/usr/local/apache2/htdocs:ro", "-v", f"{WORK}/logs-apache:/logs", os.environ["HTTPD_IMAGE"])
    threading.Thread(target=http.server.ThreadingHTTPServer((SERVER, COPY), Others).serve_forever, daemon=True).start()
    for name, port in PORTS.items():
        if not wait(lambda: sh("curl", "-sf", "-o", "/dev/null", f"http://{SERVER}:{port}/", check_exit=False).returncode == 0, 30):
            raise RuntimeError(name + " does not answer: " + sh("docker", "logs", "lab-" + name, check_exit=False).stderr[-1500:])
    return logs


def visit(address, visitor, seen_in):
    """One person with a real browser. Waits until the web server has logged the visit."""
    sh("ip", "-n", "visitors", "addr", "flush", "dev", "pub1")
    sh("ip", "-n", "visitors", "addr", "add", visitor + "/24", "dev", "pub1")
    sh("ip", "-n", "visitors", "route", "replace", "default", "dev", "pub1")
    sh("ip", "neigh", "flush", "dev", "pub0")
    profile = tempfile.mkdtemp(prefix="chrome-")
    names = ",".join(f"MAP {name} {SERVER}" for name in (REAL, SHOP, PARTNER, "*.test", "login-harborline.example", "harborline.example.sign-in.example"))
    done = subprocess.run(["ip", "netns", "exec", "visitors", "google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--user-data-dir=" + profile,
                           "--no-first-run", "--disable-background-networking", "--host-resolver-rules=" + names, "--virtual-time-budget=5000", "--dump-dom", address],
                          capture_output=True, text=True, timeout=120, env=dict(os.environ, HOME=profile))
    shutil.rmtree(profile, ignore_errors=True)
    there = wait(lambda: [line for line in open(seen_in, errors="replace") if line.startswith(visitor + " ")], 10)
    if not there:
        raise RuntimeError(f"no visit of {visitor} in the log: {done.stdout[-500:]} {done.stderr[-800:]}")
    return there


def main():
    sites()
    network()
    logs = servers()
    for name, port in PORTS.items():
        people = iter(VISITORS)
        row = f"{ROW} {name}"
        check_page = {"hosts": [REAL, "*.harborline.example"], "files": ["/static/login.css", "/static/login.*.js"]}
        with Engine({"api_fortress": {"sign_in_page": check_page}}, extra={"collectors": {"enabled": True, "sources": [{"type": "nginx", "log_path": logs[name]}]}}, name=name) as e:
            copies = lambda: e.alerts("api_fortress", "sign_in_page_copied")
            time.sleep(2)
            lines = visit(f"http://{REAL}:{port}/", next(people), logs[name])
            check(f"{row} real page setup", any(f"http://{REAL}:{port}/" in line and "login.css" in line for line in lines), f"{len(lines)} lines, for example {lines[-1].strip()[:250]}")
            visit(f"http://{SHOP}:{port}/", next(people), logs[name])
            visit(f"http://{PARTNER}:{COPY}/logo/{name}", next(people), logs[name])
            for _ in range(2):
                sh("curl", "-sf", "-o", "/dev/null", f"http://{SERVER}:{port}/static/login.css")  # a program without a Referer
            sh("curl", "-sf", "-o", "/dev/null", "-e", "http://localhost:3000/", f"http://{SERVER}:{port}/static/login.css")  # a developer of the page
            hidden = visit(f"http://{PARTNER}:{COPY}/hidden/{name}", next(people), logs[name])
            time.sleep(6)
            check(f"{row} ordinary visitors", not copies(), f"real page, second own site, partner with the logo, no Referer: {len(copies())} alerts")
            check(f"{row} hidden Referer", all('"-"' in line for line in hidden), "a copy that hides the Referer is not found, as the guide says")

            bad = f"http://login-harborline.example:{COPY}/copy/{name}"
            first = next(people)
            lines = visit(bad, first, logs[name])
            check(f"{row} copy setup", any("login-harborline.example" in line for line in lines), lines[-1].strip()[:250])
            one = wait(copies, 20)
            check(f"{row} first visitor of a copy", len(one) == 1 and one[0]["severity"] == "MEDIUM" and "login-harborline.example" in one[0]["description"] and first in one[0]["description"], f"{[(a['severity'], a['description'][:300]) for a in one]}")
            visit(bad, first, logs[name])
            visit(bad, next(people), logs[name])
            time.sleep(6)
            check(f"{row} the same visitor and a second one", len(copies()) == 1, f"{len(copies())} alert(s)")
            visit(bad, next(people), logs[name])
            wait(lambda: len(copies()) == 2, 20)
            check(f"{row} third visitor", sorted(a["severity"] for a in copies()) == ["HIGH", "MEDIUM"], f"{[a['severity'] for a in copies()]}")
            visit(f"http://harborline.example.sign-in.example:{COPY}/copy/{name}", next(people), logs[name])
            wait(lambda: len(copies()) == 3, 20)
            check(f"{row} name that starts like ours", len(copies()) == 3 and any("harborline.example.sign-in.example" in a["description"] for a in copies()), f"{len(copies())} alerts")
            visit(f"http://{REAL}:{port}/", next(people), logs[name])
            time.sleep(5)
            check(f"{row} real page afterwards", len(copies()) == 3 and REAL + " uses" not in str(copies()), "the real page raises nothing more")


run_row(ROW, main)
