"""M02/M04 (and M03's gateway check): a real nginx that asks the running engine and enforces the answer.

nginx authenticates the client, asks before it forwards (auth_request) or sends
a copy (mirror), and writes what it did to its log. A small adapter turns the
question into a documented API event; a log shipper reports the outcome with an
enrolled sensor credential.

Needs: nginx, openssl, curl, ONESEC_BIN.
"""
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lib import Engine, check, free_port, kinds, run_row, sh, wait

WORK = tempfile.mkdtemp(prefix="gateway-")
MODULES = ("injection_shield", "api_fortress")
CLIENT = "203.0.113.50"
reached = []


class Backend(BaseHTTPRequestHandler):
    def answer(self):
        reached.append(f"{self.command} {self.path}")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")

    do_GET = do_DELETE = answer

    def log_message(self, *args):
        pass


def adapter(engine):
    class Adapter(BaseHTTPRequestHandler):
        def ask(self):
            head = self.headers
            url = urllib.parse.urlsplit(head["X-Original-URI"])
            route = url.path.split("/")[1]
            event_id = engine.send({"type": "http_request", "source": "shop-nginx", "source_ip": head["X-Client"],
                                    "request_id": head["X-Request-ID"], "summary": "request at the gateway",
                                    "details": {"tenant_id": "shop", "method": head["X-Original-Method"],
                                                "path": url.path[len(route) + 1:], "query": urllib.parse.unquote_plus(url.query),
                                                "user_id": head["X-User"], "user_role": head["X-Role"]}})
            # A mirrored copy waits too: nginx writes its log line after the copy is answered.
            found = engine.flagged(event_id, MODULES)
            deny = self.path == "/decide" and found
            self.send_response(403 if deny else 204)
            self.end_headers()

        do_GET = do_DELETE = do_POST = ask

        def log_message(self, *args):
            pass

    return Adapter


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


def start_nginx(port, backend, decider, engine):
    with open(os.path.join(WORK, "htpasswd"), "w") as f:
        for user in ("alice", "bob"):
            f.write(f"{user}:{sh('openssl', 'passwd', '-apr1', user + '-pw').stdout.strip()}\n")
    copy = """proxy_set_header X-Request-ID $rid; proxy_set_header X-Original-URI $request_uri;
      proxy_set_header X-Original-Method $request_method; proxy_set_header X-Client $remote_addr;
      proxy_set_header X-User $remote_user; proxy_set_header X-Role $role;"""
    auth = 'auth_basic "shop"; auth_basic_user_file %s/htpasswd;' % WORK
    temp = "".join(f"{kind}_temp_path {WORK}/{kind};\n" for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    conf = f"""
daemon off; pid {WORK}/nginx.pid; error_log {WORK}/error.log;
events {{}}
http {{
  {temp}
  log_format gateway escape=json '{{"rid":"$rid","status":$status,"route":"$route","uri":"$request_uri"}}';
  access_log {WORK}/access.log gateway;
  map $remote_user $role {{ default ""; alice admin; bob user; }}
  server {{
    listen 127.0.0.1:{port};
    set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;
    set $rid $request_id;
    location /enforced/ {{ set $route enforced; {auth} auth_request /_decide; proxy_pass http://127.0.0.1:{backend}; }}
    location /silent/ {{ set $route silent; {auth} auth_request /_decide; proxy_pass http://127.0.0.1:{backend}; }}
    location /observed/ {{ set $route observed; {auth} mirror /_copy; proxy_pass http://127.0.0.1:{backend}; }}
    location /manage/ {{ set $route manage; {auth} auth_request /_access; proxy_pass http://127.0.0.1:{backend}; }}
    location = /_decide {{ internal; proxy_pass_request_body off; proxy_set_header Content-Length ""; {copy} proxy_pass http://127.0.0.1:{decider}/decide; }}
    location = /_copy {{ internal; proxy_pass_request_body off; proxy_set_header Content-Length ""; {copy} proxy_pass http://127.0.0.1:{decider}/copy; }}
    location = /_access {{ internal; proxy_method POST; proxy_pass_request_body off;
      proxy_set_header Content-Type application/json; proxy_set_header Authorization "Bearer {engine.key}";
      proxy_set_body '{{"source_ip":"$remote_addr","operator":"$remote_user","identity_verified":true,"target":"controller-17","action":"configure"}}';
      proxy_pass http://127.0.0.1:{engine.port}/api/v1/access/check; }}
  }}
}}
"""
    path = os.path.join(WORK, "nginx.conf")
    with open(path, "w") as f:
        f.write(conf)
    process = subprocess.Popen(["nginx", "-p", WORK, "-c", path, "-e", os.path.join(WORK, "error.log")])
    time.sleep(1)
    if process.poll() is not None:
        raise RuntimeError("nginx did not start")
    return process


def request(port, path, user="bob", password=None, method="GET", client=CLIENT):
    return sh("curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "30", "-X", method, "-u",
              f"{user}:{password or user + '-pw'}", "-H", f"X-Forwarded-For: {client}", f"http://127.0.0.1:{port}{path}").stdout


def main():
    settings = {"outcome_sources": ["sensor/edge-gateway"], "outcome_timeout_seconds": 20}
    engine = Engine({"injection_shield": settings, "api_fortress": settings, "iot_shield": {}},
                    extra={"sensors": {"enabled": True, "state_dir": os.path.join(WORK, "sensors")},
                           "management_access": {"allowed_sources": ["203.0.113.0/24"], "allowed_operators": ["alice"]}},
                    folder=WORK)
    print(sh("nginx", "-v").stderr.strip(), flush=True)
    with engine:
        status, enrolled = engine.api("POST", "/api/v1/sensors", {
            "id": "edge-gateway", "host_id": "edge-gateway.test", "scopes": [{"module": "external", "type": "http_response"}]})
        if status not in (200, 201):
            raise RuntimeError(f"enrollment answered {status}: {enrolled}")
        token = enrolled["token"]
        port = free_port()
        nginx = start_nginx(port, serve(Backend), serve(adapter(engine)), engine)
        try:
            flows(engine, port, token)
        finally:
            with open(os.path.join(WORK, "error.log")) as f:
                print("nginx error log:\n" + f.read()[-1500:], flush=True)
            nginx.terminate()


def flows(engine, port, token):
    log = []
    with open(os.path.join(WORK, "access.log"), "a+") as access:
        def shipped(report=True):
            """Read nginx's new log line and send it to the engine, as a log shipper does."""
            line = wait(access.readline, 10)
            entry = json.loads(line)
            log.append(entry)
            if report:
                engine.send({"module": "external", "type": "http_response", "source": "edge-gateway", "request_id": entry["rid"],
                             "summary": "what nginx did", "details": {"tenant_id": "shop", "status_code": entry["status"],
                             "enforcement_outcome": "blocked" if entry["status"] == 403 else "completed"}}, key=token)
            return entry

        def run(label, row, path, want_status, want_reached, report=True, **kwargs):
            before = len(reached)
            status = request(port, path, **kwargs)
            entry = shipped(report)
            check(row, status == want_status and (len(reached) > before) == want_reached,
                  f"{label}: nginx answered {status}, backend reached {len(reached) > before}")
            return entry

        attack = "/search?q=1%27+UNION+SELECT+username%2Cpassword+FROM+users--"
        admin = "/admin/users/42"
        # This adapter decides by alerts, and the same attack again from one address raises none.
        others = [f"203.0.113.{n}" for n in (61, 62)]
        run("an ordinary search is forwarded", "M04", "/enforced/search?q=garden+chairs", "200", True)
        run("an ordinary read is forwarded", "M02", "/enforced/api/products/7", "200", True)
        run("SQL injection is refused before the backend", "M04", "/enforced" + attack, "403", False)
        run("an ordinary user deleting an account is refused", "M02", "/enforced" + admin, "403", False, method="DELETE")
        allowed_injection = run("SQL injection on a route that only mirrors", "M04", "/observed" + attack, "200", True, client=others[0])
        allowed_api = run("the same deletion on a route that only mirrors", "M02", "/observed" + admin, "200", True, method="DELETE")
        silent = run("SQL injection on a route that reports nothing", "M04", "/silent" + attack, "403", False, report=False, client=others[1])
        engine.send({"module": "external", "type": "http_response", "source": "edge-gateway", "request_id": silent["rid"],
                     "summary": "forged", "details": {"tenant_id": "shop", "status_code": 403, "enforcement_outcome": "blocked"}})

        def outcomes(module):
            return engine.evidence(module)["enforcement_outcomes"]

        want = {"injection_shield": {"flagged": 3, "blocked": 1, "allowed": 1, "unconfirmed": 1, "rejected": 1},
                "api_fortress": {"flagged": 2, "blocked": 1, "allowed": 1, "unconfirmed": 0}}
        for module, row in (("injection_shield", "M04"), ("api_fortress", "M02")):
            wait(lambda: all(outcomes(module)[k] == v for k, v in want[module].items()), 40, 1)
            got = outcomes(module)
            check(row, all(got[k] == v for k, v in want[module].items()) and got["pending"] == 0 and got["contradictory"] == 0,
                  f"{module} outcome counters {json.dumps({k: v for k, v in got.items() if k != 'evidence'})}")
            alerts = engine.alerts(module, "flagged_request_allowed")
            expected = allowed_injection["rid"] if module == "injection_shield" else allowed_api["rid"]
            check(row, [a["metadata"]["request_id"] for a in alerts] == [expected],
                  f"{module}: the not-blocked request raises flagged_request_allowed: {len(alerts)} alert(s)")

        # M03: the documented access check in front of a management page.
        row = "M03-gateway"
        run("listed operator from a listed network", row, "/manage/controller", "200", True, user="alice", report=False)
        run("operator that is not listed", row, "/manage/controller", "403", False, user="bob", report=False)
        run("listed operator from another network", row, "/manage/controller", "403", False, user="alice", client="198.51.100.20", report=False)
        run("wrong password", row, "/manage/controller", "401", False, user="alice", password="guess", report=False)
        engine.stop()
        run("engine stopped: nginx fails closed", row, "/manage/controller", "500", False, user="alice", report=False)


run_row("M02/M04", main)
