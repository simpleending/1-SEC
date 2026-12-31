"""COLLECT-nginx: the access log of a real nginx."""

import json
import time

from harness import Engine, check, file_lines, main, note, run, sh

ROW = "COLLECT-nginx"
LOG = "/var/log/nginx/access.log"


def get(path, scheme="http"):
    sh(f"curl -s -m 5 -o /dev/null '{scheme}://127.0.0.1{path}'", ok=False)


def sql_alert(marker):
    return lambda a: a["module"] == "injection_shield" and marker in json.dumps(a)


def probe(marker):
    get(f"/{marker}?id=1%27%20UNION%20SELECT%20{marker},password%20FROM%20users--")


def ordinary():
    for path in ("/", "/index.nginx-debian.html", "/favicon.ico", "/about?page=2"):
        get(path)


def test():
    sh("command -v nginx || (apt-get update && apt-get install -y nginx)")
    version = run("nginx", "-v").strip()
    note(version)
    sh("systemctl stop nginx; rm -f /var/log/nginx/*.log*", ok=False)
    engine = Engine([("nginx", LOG)]).start()
    run("systemctl", "start", "nginx")
    get("/")
    engine.wait_open()

    engine.quiet(f"{ROW} quiet", 45, ordinary)
    probe("alpha")
    time.sleep(5)
    note("alerts after the probe: " + json.dumps([a for a in engine.alerts()][:1])[:1200])
    first = engine.expect(f"{ROW} alert", "SQL injection in a real request", sql_alert("alpha"))
    if first:
        a = first[0]
        note("the alert: " + json.dumps(a)[:900])
        check(f"{ROW} names", "127.0.0.1" in json.dumps(a), f"source address in the alert: {a['description'][:300]}")

    run("logrotate", "-f", "/etc/logrotate.d/nginx")
    time.sleep(2)
    probe("bravo")
    engine.expect(f"{ROW} after rotation", "probe after logrotate", sql_alert("bravo"))

    run("systemctl", "restart", "nginx")
    probe("charlie")
    engine.expect(f"{ROW} after restart", "probe after an nginx restart", sql_alert("charlie"))
    engine.settle()
    engine.account(ROW, file_lines(LOG + "*"))

    # What real scanners send: TLS to the plain port, a request with no
    # protocol version, and bytes that are no request at all.
    before = engine.lines()
    unread_before = engine.rows()[0].get("unconfirmed_lines") or 0
    sizes = len(open(LOG, errors="replace").readlines())
    sh("curl -sk -m 5 https://127.0.0.1:80/ ; true", ok=False)
    sh("printf 'GET /etc/passwd\\r\\n' | timeout 5 nc 127.0.0.1 80 > /dev/null; true", ok=False)
    sh("printf 'junk\\r\\n\\r\\n' | timeout 5 nc 127.0.0.1 80 > /dev/null; true", ok=False)
    engine.settle()
    new = open(LOG, errors="replace").readlines()[sizes:]
    for line in new:
        note("nginx wrote: " + line.rstrip())
    unread = (engine.rows()[0].get("unconfirmed_lines") or 0) - unread_before
    check(f"{ROW} unusual requests", len(new) > 0 and engine.lines() - before == len(new) and unread == 0,
          f"nginx wrote {len(new)} lines for scanner-like requests, the engine counted {engine.lines() - before} "
          f"and did not understand {unread}")
    sh("systemctl stop nginx")


main(test)
