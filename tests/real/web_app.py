"""Two small applications behind real web servers.

  api      an API made with FastAPI, which writes its own OpenAPI file. Envoy asks
           the door with the body, and Caddy behind it writes the log with the status.
  uploads  an upload form in PHP. Traefik asks the door with the body.

Needs: docker with host networking, root, ONESEC_BIN. For api the packages of
tests/real/demo-api-requirements.txt, for uploads php, pandoc, zip, ImageMagick
and rsvg-convert.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import zipfile

from lib import BIN, Engine, check, free_port, run_row, sh, wait

IMAGES = {
    "caddy": "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
    "traefik": "traefik:v3.8.3@sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09",
    "envoy": "envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed",
}
WORK = tempfile.mkdtemp(prefix="app-")
DOOR, APP, FRONT, MIDDLE = (free_port() for _ in range(4))
APP = int(os.environ.get("APP_PORT", APP))  # the program of serve-api gets ours
LOG = os.path.join(WORK, "logs", "caddy.log")
OFF = {"enabled": False, "dry_run": False}  # only the door acts
ANN, BOB, MAX = (f"127.0.1.{n}" for n in (2, 3, 5))
EVE = "93.184.20.4"  # from outside, on the loopback of this computer


def door(**more):
    return dict({"enabled": True, "listen": f"127.0.0.1:{DOOR}", "trusted_proxies": ["127.0.0.1"], "time_limit_ms": 500}, **more)


def container(name, text, inside, *command, options=()):
    path = os.path.join(WORK, name + ".conf")
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o644)
    sh("docker", "run", "-d", "--name", "app-" + name, "--network", "host", "-v", f"{path}:{inside}:ro", "-v", f"{os.path.dirname(LOG)}:/logs", *options, IMAGES[name], *command)


def ask(target, *more, visitor=ANN, port=None, stdin=None):
    """Status and text, from curl."""
    done = sh("curl", "-sS", "-m", "30", "--interface", visitor, "-w", "\n%{http_code}", "--path-as-is", *more, f"http://127.0.0.1:{port or FRONT}{target}", input=stdin)
    text, _, status = done.stdout.rpartition("\n")
    return int(status), text


def started(target="/"):
    def up():
        try:
            return ask(target)[0] < 500
        except RuntimeError:
            return False
    if not wait(up, 60):
        raise RuntimeError("the servers did not start")


def told(engine, visitor=None, kind=None):
    rows = [a for a in engine.alerts(kind=kind) if visitor is None or (a.get("metadata") or {}).get("source_ip") == visitor]
    return [(a["severity"], a["type"], a["description"][:230]) for a in rows]


# --- the API ---------------------------------------------------------------

def api_program():
    from fastapi import Depends, FastAPI, HTTPException, Security
    from fastapi.security import HTTPBearer
    from pydantic import BaseModel, ConfigDict, Field

    app, bearer = FastAPI(title="Chairs"), HTTPBearer(auto_error=False)
    people = {"ann-token": "ann", "bob-token": "bob"}

    def person(sent=Security(bearer)):
        if sent is None or sent.credentials not in people:
            raise HTTPException(401)
        return people[sent.credentials]

    class Order(BaseModel):
        model_config = ConfigDict(extra="forbid")
        item: str = Field(max_length=40)
        amount: int = Field(ge=1, le=99)

    @app.get("/products")
    def products(sort: str = "price"):
        return [{"id": 1, "name": "chair", "price": 40}]

    @app.get("/orders/{number}")  # the fault: everybody who is signed in reads every order
    def order(number: int, who=Depends(person)):
        return {"id": number, "item": "chair", "amount": 2}

    @app.post("/orders", status_code=201)
    def new_order(order: Order, who=Depends(person)):
        return {"id": 9, "item": order.item, "amount": order.amount}

    @app.get("/reports/{number}")  # the fault: the file says that a sign-in is needed, and nobody checks it
    def report(number: int, sent=Security(bearer)):
        return {"id": number, "sales": 7}

    @app.post("/signup", status_code=201)
    def sign_up(name: str):
        return {"name": name}

    @app.get("/old/export")
    def export():
        return [1, 2, 3]
    return app


def serve_api():
    import uvicorn
    uvicorn.run(api_program(), host="127.0.0.1", port=APP, log_level="warning", access_log=False)


def envoy_settings():
    kind = "type.googleapis.com/envoy.extensions."

    def cluster(name, port):
        return {"name": name, "type": "STATIC", "connect_timeout": "1s", "load_assignment": {"cluster_name": name, "endpoints": [
            {"lb_endpoints": [{"endpoint": {"address": {"socket_address": {"address": "127.0.0.1", "port_value": port}}}}]}]}}
    filters = [
        {"name": "onesec", "typed_config": {"@type": kind + "filters.http.ext_authz.v3.ExtAuthz", "failure_mode_allow": False,
                                            "allowed_headers": {"patterns": [{"safe_regex": {"regex": ".*"}}]}, "with_request_body": {"max_request_bytes": 65536, "allow_partial_message": True},
                                            "http_service": {"server_uri": {"uri": f"http://127.0.0.1:{DOOR}", "cluster": "onesec", "timeout": "1s"}, "path_prefix": "/ask/envoy"}}},
        {"name": "router", "typed_config": {"@type": kind + "filters.http.router.v3.Router"}}]
    return json.dumps({"static_resources": {"clusters": [cluster("onesec", DOOR), cluster("caddy", MIDDLE)], "listeners": [
        {"name": "front", "address": {"socket_address": {"address": "127.0.0.1", "port_value": FRONT}}, "filter_chains": [{"filters": [
            {"name": "http", "typed_config": {"@type": kind + "filters.network.http_connection_manager.v3.HttpConnectionManager", "stat_prefix": "front", "use_remote_address": True, "http_filters": filters,
                                              "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": [{"match": {"prefix": "/"}, "route": {"cluster": "caddy"}}]}]}}}]}]}]}})


def api():
    open(LOG, "w").close()
    os.chmod(LOG, 0o666)
    sh("ip", "addr", "replace", EVE + "/32", "dev", "lo")
    program = subprocess.Popen([sys.executable, os.path.abspath(__file__), "serve-api"], env=dict(os.environ, APP_PORT=str(APP)))
    try:
        container("envoy", envoy_settings(), "/etc/envoy/envoy.yaml", "-c", "/etc/envoy/envoy.yaml", "--log-level", "warning", options=("-e", "ENVOY_UID=0"))
        container("caddy", f"{{\n admin off\n auto_https off\n persist_config off\n servers {{\n trusted_proxies static 127.0.0.1/32\n }}\n}}\n:{MIDDLE} {{\n log {{\n output file /logs/caddy.log {{\n mode 0644\n }}\n format json\n }}\n reverse_proxy 127.0.0.1:{APP}\n}}\n", "/etc/caddy/Caddyfile")
        if not wait(lambda: subprocess.run(["curl", "-sf", "-o", os.devnull, f"http://127.0.0.1:{MIDDLE}/products"]).returncode == 0, 60):
            raise RuntimeError("the API did not start")
        doc = json.loads(ask("/openapi.json", port=APP)[1])
        del doc["paths"]["/old/export"]  # the owner has forgotten this one
        file = os.path.join(WORK, "openapi.json")
        with open(file, "w") as f:
            json.dump(doc, f)
        hints = sh(BIN, "api", "check", file).stdout
        check("API", "GET /products" in hints and "/orders" not in hints and "/reports" not in hints, f"1sec api check reads the file of FastAPI: {hints.strip()[-400:]}")
        settings = {"injection_shield": {}, "api_fortress": {"openapi_spec": file, "flows": [{"name": "sign-up", "path": "/signup", "max": 5, "window_minutes": 60}]}}
        extra = {"enforcement": OFF, "web_door": door(block=[{"path": "/orders", "rules": ["schema_violation"]}]),
                 "collectors": {"enabled": True, "sources": [{"type": "json", "log_path": LOG, "tag": "shop", "trusted_proxies": ["127.0.0.1"]}]}}
        engine = Engine(settings, extra)
        with engine:
            started("/products")
            time.sleep(2)
            api_checks(engine)
        # The list of routes outlives a restart.
        with engine:
            kept = routes(engine)
            check("API", kept.get("GET /orders/{number}", {}).get("calls", 0) >= 160 and "GET /old/export" in kept, f"after a restart the routes are still known: {sorted(kept)}")
    finally:
        program.terminate()


def routes(engine, *options):
    done = sh(BIN, "api", "list", "--json", *options, "--config", engine.path, "--api-key", engine.key, env=engine.env(), cwd=engine.folder)
    return {f"{r['method']} {r['path']}": r for r in json.loads(done.stdout)["routes"]}


def signed(who):
    return ("-H", f"Authorization: Bearer {who}-token")


def order_form(**fields):
    return ("-H", "Content-Type: application/json", "-d", json.dumps(fields))


def api_checks(engine):
    # A day of ordinary use.
    good = [ask("/products?sort=name"), *(ask(f"/orders/{n}", *signed("ann")) for n in (1041, 1187, 2290)), ask("/orders", *signed("ann"), *order_form(item="chair", amount=3)), ask("/signup?name=ann", "-X", "POST"), ask("/reports/3", *signed("ann"))]
    check("API", [s for s, _ in good] == [200, 200, 200, 200, 201, 201, 200], f"ordinary calls pass the door and both servers: {[s for s, _ in good]}")
    time.sleep(6)
    check("API", not told(engine, ANN), f"and raise no alert: {told(engine, ANN)}")

    # Requests that do not fit the file.
    wrong = {"a text in place of a number": order_form(item="chair", amount="many"), "a field too many": order_form(item="chair", amount=1, price=0), "an amount of 500": order_form(item="chair", amount=500), "a field too few": order_form(amount=1)}
    got = {what: ask("/orders", *signed("bob"), *form, visitor=BOB)[0] for what, form in wrong.items()}
    check("API", set(got.values()) == {403}, f"what does not fit the OpenAPI file is refused at the door: {got}")
    rows = wait(lambda: (lambda r: r if len(r) >= 4 else None)(told(engine, BOB, "schema_violation")), 20) or told(engine, BOB)
    check("API", len(rows) == 4 and "bob-token" not in json.dumps(engine.alerts()), f"one alert for each: {rows}")

    # The forgotten route and the open one.
    ask("/old/export", visitor=MAX)
    ask("/reports/4", visitor=MAX)
    rows = wait(lambda: told(engine, MAX, "open_route"), 20) or []
    check("API", len(rows) == 1 and "/reports/" in rows[0][2], f"the route that forgot its sign-in: {rows}")
    hidden = wait(lambda: routes(engine, "--undeclared"), 20)
    check("API", list(hidden) == ["GET /old/export"], f"1sec api list --undeclared shows only the forgotten route: {list(hidden)}")
    unguarded = routes(engine, "--open")
    check("API", "GET /reports/{number}" in unguarded and "GET /orders/{number}" not in unguarded, f"1sec api list --open: {sorted(unguarded)}")

    # Somebody signed in reads the orders of everybody, one after the other.
    for n in range(3000, 3160):
        ask(f"/orders/{n}", *signed("bob"), visitor=EVE)
        time.sleep(0.03)
    rows = wait(lambda: [r for r in told(engine, EVE) if r[0] == "HIGH"], 30) or []
    check("API", len(rows) == 1 and "orders" in rows[0][2], f"160 orders in a row are one high alert: {told(engine, EVE)}")

    # More sign-ups than anybody needs.
    for n in range(9):
        ask(f"/signup?name=x{n}", "-X", "POST", visitor="127.0.1.6")
    rows = wait(lambda: told(engine, "127.0.1.6"), 20) or []
    time.sleep(3)
    rows = told(engine, "127.0.1.6")
    check("API", len(rows) == 1 and "sign-up" in rows[0][2], f"nine sign-ups from one address are one alert: {rows}")


# --- the upload form --------------------------------------------------------

FORM = """<?php
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { echo '<form method=post enctype=multipart/form-data><input type=file name=file></form>'; exit; }
$to = __DIR__ . '/uploads/' . basename($_FILES['file']['name']);
echo move_uploaded_file($_FILES['file']['tmp_name'], $to) ? 'saved' : 'failed';
"""
# It only says that it runs.
HARMLESS = "<?php echo 'this file ' . 'runs'; ?>"


def make_files():
    at = lambda name: os.path.join(WORK, name)
    with open(at("text.md"), "w") as f:
        f.write("# Report\n\nThe chairs arrived on Monday.\n\n- PHP runs the shop\n- the file `<?xml` begins each page\n")
    with open(at("a.svg"), "w") as f:
        f.write('<svg xmlns="http://www.w3.org/2000/svg" width="300" height="200"><rect width="300" height="200" fill="teal"/><circle cx="90" cy="90" r="60" fill="gold"/></svg>')
    sh("convert", "-size", "320x240", "plasma:teal-gold", "-quality", "80", at("photo.jpg"))
    sh("convert", "-size", "64x64", "plasma:red-blue", at("logo.png"))
    sh("rsvg-convert", "-f", "pdf", "-o", at("plan.pdf"), at("a.svg"))
    sh("pandoc", "-o", at("report.docx"), at("text.md"))
    with open(at("list.csv"), "w") as f:
        f.write("name;price\nchair;40\n")
    sh("zip", "-q", "-j", at("photos.zip"), at("photo.jpg"), at("logo.png"))
    good = {"photo.jpg": "image/jpeg", "logo.png": "image/png", "plan.pdf": "application/pdf", "report.docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "list.csv": "text/csv", "photos.zip": "application/zip"}
    with open(at("script"), "w") as f:
        f.write(HARMLESS)
    sh("convert", at("photo.jpg"), "-set", "comment", HARMLESS, at("comment.jpg"))

    with zipfile.ZipFile(at("away.zip"), "w") as z:
        z.writestr("../../uploads/away.txt", "outside")
    bad = {"a script that calls itself a picture": ("script", "avatar.php", "image/jpeg"), "a picture with a script inside": ("comment.jpg", "holiday.jpg", "image/jpeg"), "an archive that leaves its folder": ("away.zip", "away.zip", "application/zip")}
    return good, bad


def send(path, name, kind, visitor):
    return ask("/", "-F", f"file=@{os.path.join(WORK, path)};type={kind};filename={name}", visitor=visitor)


def uploads():
    good, bad = make_files()
    site = os.path.join(WORK, "site")
    saved = os.path.join(site, "uploads")
    os.makedirs(saved)
    with open(os.path.join(site, "index.php"), "w") as f:
        f.write(FORM)
    program = subprocess.Popen(["php", "-S", f"127.0.0.1:{APP}", "-t", site], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        app = {"loadBalancer": {"servers": [{"url": f"http://127.0.0.1:{APP}"}]}}
        container("traefik", json.dumps({"http": {"routers": {"shop": {"entryPoints": ["web"], "rule": "PathPrefix(`/`)", "middlewares": ["onesec"], "service": "app"}},
                  "middlewares": {"onesec": {"forwardAuth": {"address": f"http://127.0.0.1:{DOOR}/ask/traefik", "forwardBody": True, "maxBodySize": 65536}}}, "services": {"app": app}}}), "/etc/traefik/dynamic.yml",
                  f"--entrypoints.web.address=127.0.0.1:{FRONT}", "--providers.file.filename=/etc/traefik/dynamic.yml", "--global.checknewversion=false", "--global.sendanonymoususage=false")
        modules = {"injection_shield": {}, "api_fortress": {}}
        with Engine(modules, {"web_door": door(), "enforcement": OFF}, name="watch") as engine:
            started()
            got = {name: send(name, name, kind, ANN) for name, kind in good.items()}
            same = [name for name in good if sh("cmp", os.path.join(WORK, name), os.path.join(saved, name), check_exit=False).returncode == 0]
            check("UPLOADS", all(v == (200, "saved") for v in got.values()) and len(same) == len(good), f"six ordinary files arrive whole: {got}")
            time.sleep(4)
            check("UPLOADS", not told(engine, ANN), f"and raise no alert: {told(engine, ANN)}")
            for n, (what, (path, name, kind)) in enumerate(bad.items()):
                visitor = f"127.0.2.{n + 2}"
                status, text = send(path, name, kind, visitor)
                rows = wait(lambda: told(engine, visitor), 20) or []
                check("UPLOADS", (status, text) == (200, "saved") and len(rows) == 1 and rows[0][0] in ("HIGH", "CRITICAL"), f"{what} is one alert while the door only reports: {status} {rows}")
            status, text = ask("/uploads/avatar.php?cmd=id", visitor=MAX)
            rows = wait(lambda: told(engine, MAX), 20) or []
            check("UPLOADS", "this file runs" in text and [r[:2] for r in rows] == [("CRITICAL", "web_shell_command")], f"the script really runs when somebody opens it, and that is critical: {text!r} {rows}")
        for name in os.listdir(saved):
            os.remove(os.path.join(saved, name))
        with Engine(modules, {"web_door": door(block=[{"path": "/*", "rules": ["all"]}]), "enforcement": OFF}, name="block") as engine:
            started()
            got = {what: send(path, name, kind, BOB)[0] for what, (path, name, kind) in bad.items()}
            check("UPLOADS", set(got.values()) == {403} and not os.listdir(saved), f"the door refuses them and nothing is saved: {got} {os.listdir(saved)}")
            got = {name: send(name, name, kind, MAX)[0] for name, kind in good.items()}
            check("UPLOADS", set(got.values()) == {200} and len(os.listdir(saved)) == len(good), f"ordinary files still pass: {got}")
    finally:
        program.terminate()


def main():
    os.makedirs(os.path.dirname(LOG))
    os.chmod(WORK, 0o755)
    os.chmod(os.path.dirname(LOG), 0o777)
    try:
        {"api": api, "uploads": uploads}[sys.argv[1]]()
    finally:
        for name in IMAGES:
            if subprocess.run(["docker", "inspect", "app-" + name], capture_output=True).returncode == 0:
                logs = subprocess.run(["docker", "logs", "--tail", "15", "app-" + name], capture_output=True, text=True)
                print(f"--- {name}\n{(logs.stdout + logs.stderr)[-1500:]}", flush=True)
                subprocess.run(["docker", "rm", "-f", "app-" + name], capture_output=True)


if __name__ == "__main__":
    if sys.argv[1] == "serve-api":
        serve_api()
    else:
        run_row("WEB-APP-" + sys.argv[1], main)
