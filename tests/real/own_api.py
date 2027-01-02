"""`1sec api test` against a small API made with FastAPI, which also writes the
OpenAPI file. Four faults are planted, and correct routes stand beside them.

Before 1-SEC runs, this script asks the API itself, so that the faults are known
to be real. What arrived is read from the API's own list and from a second
server, which the file and a redirect name and which must never be asked.
"""
import http.server
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request

from lib import BIN, check, free_port, run_row, sh, wait

ELSEWHERE = []


class Elsewhere(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ELSEWHERE.append(self.path)
        self.send_response(200)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


class Shop:
    def __init__(self, mode, folder, elsewhere):
        self.ann, self.bob = secrets.token_hex(12), secrets.token_hex(12)
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.list = os.path.join(folder, mode + ".requests")
        open(self.list, "w").close()
        env = dict(os.environ, MODE=mode, ELSEWHERE=elsewhere, ANN=self.ann, BOB=self.bob, PORT=str(self.port), REQUESTS=self.list)
        self.process = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "own_api_demo.py")], env=env)
        if not wait(lambda: self.ask("/news")[0] == 200, 60):
            raise RuntimeError("the demo API did not start")
        self.file = os.path.join(folder, mode + ".json")
        with open(self.file, "w", encoding="utf8") as f:
            f.write(self.ask("/openapi.json")[1])

    def ask(self, path, token=None):
        request = urllib.request.Request(self.url + path, headers={"Authorization": "Bearer " + token} if token else {})
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()
        except OSError:
            return 0, ""

    def test(self, *options, other=True):
        open(self.list, "w").close()
        env = dict(os.environ, NO_COLOR="1", ONESEC_API_TEST_TOKEN=self.ann)
        if other:
            env["ONESEC_API_TEST_OTHER_TOKEN"] = self.bob
        done = sh(BIN, "api", "test", self.file, "--url", self.url, "--rate", "10", *options, check_exit=False, env=env)
        print(done.stdout[-6000:] + done.stderr, flush=True)
        for token in (self.ann, self.bob):
            if token in done.stdout + done.stderr:
                check("own-api", False, "the output shows a token")
        with open(self.list, encoding="utf8") as f:
            return done, f.read().splitlines()


def result(report, path, ask):
    return next((q["result"] for r in report["routes"] if r["path"] == path for q in r["questions"] if q["ask"] == ask), "missing")


def body():
    folder = tempfile.mkdtemp(prefix="own-api-")
    other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    elsewhere = f"http://127.0.0.1:{other.server_port}"
    shop = Shop("faulty", folder, elsewhere)
    try:
        truth = {
            "reports without a sign-in": shop.ask("/reports")[0],
            "exports with a wrong token": shop.ask("/exports", "wrong")[0],
            "ann's order as bob": shop.ask("/orders/1001", shop.bob)[0],
            "ann's invoice as bob": shop.ask("/invoices/1001", shop.bob)[0],
            "hash in the profile": "password_hash" in shop.ask("/profile", shop.ann)[1],
        }
        check("own-api", list(truth.values()) == [200, 200, 200, 403, True], f"the faults are real: {truth}")

        done, arrived = shop.test("--record", "order_id=1001", "--value", "product_id=7", "--dry-run")
        check("own-api", done.returncode == 0 and not arrived and "/orders/1001" in done.stdout, f"--dry-run shows the plan and sends nothing: exit {done.returncode}, {len(arrived)} requests")

        done, arrived = shop.test("--record", "order_id=1001", "--value", "product_id=7", "--json")
        report = json.loads(done.stdout)
        found = sorted((f["level"], f["where"]) for f in report["findings"])
        want = [("high", "GET /exports"), ("high", "GET /orders/{order_id}"), ("high", "GET /reports"), ("medium", "GET /profile")]
        check("own-api", done.returncode == 1 and found == want, f"exactly the four planted faults: exit {done.returncode}, {found}")
        fine = {(p, a): result(report, p, a) for p, a in [
            ("/me", "without a sign-in"), ("/me", "with a wrong token"), ("/me", "what the answer holds"), ("/orders/{order_id}", "without a sign-in"),
            ("/invoices/{order_id}", "as the second user"), ("/news", "what the answer holds"), ("/exports", "without a sign-in")]}
        check("own-api", set(fine.values()) == {"fine"}, f"what is right is called fine: {fine}")
        check("own-api", result(report, "/products/{product_id}", "as the second user") == "unclear", "a record that both users read is a question, not a fault")
        check("own-api", result(report, "/session/logout", "without a sign-in") == "not tested" and result(report, "/moved", "what the answer holds") == "not tested", "logout and the redirect are not tested")
        methods = {line.split()[0] for line in arrived}
        check("own-api", methods == {"GET"} and len(arrived) == report["requests"] > 15, f"only GET arrived, {len(arrived)} requests, as the report says ({report['requests']})")
        check("own-api", not any("logout" in line for line in arrived) and all("1sec-api-test/" in line for line in arrived), "logout was not asked, and every request names 1-SEC")
        check("own-api", not ELSEWHERE, f"the server that the file and the redirect name was asked {len(ELSEWHERE)} times")

        done, arrived = shop.test("--record", "order_id=1001", "--max-requests", "4", "--json")
        check("own-api", len(arrived) == 4 and any("limit of 4" in n for n in json.loads(done.stdout)["notes"]), f"--max-requests 4: {len(arrived)} arrived")
    finally:
        shop.process.kill()

    shop = Shop("right", folder, elsewhere)
    try:
        options = ["--record", "order_id=1001", "--value", "product_id=7"]
        done, _ = shop.test(*options)
        check("own-api", done.returncode == 3 and "0 findings" in done.stdout, f"the corrected API has no finding, but open questions: exit {done.returncode}")
        done, _ = shop.test(*options, "--skip", "/session/logout,/moved,/products/*")
        check("own-api", done.returncode == 0 and "0 findings" in done.stdout, f"without the three open routes the exit code is {done.returncode}")
        right = shop.bob
        shop.bob = secrets.token_hex(12)  # a second token that works nowhere
        done, _ = shop.test(*options, "--json")
        report = json.loads(done.stdout)
        check("own-api", result(report, "/invoices/{order_id}", "as the second user") == "not tested", "a dead second token is no proof that the records are safe")
        shop.bob = right
    finally:
        shop.process.kill()
    done, _ = shop.test()
    check("own-api", done.returncode == 2 and "no answer" in done.stderr, f"an API that is down gives exit {done.returncode}, not a good result")
    check("own-api", not ELSEWHERE, "the other server was never asked")


run_row("own-api", body)
