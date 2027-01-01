"""`1sec ask` with a small real model: questions whose right answer is known.

The test sends events of its own and asks 20 questions in plain words. An answer
is right when exactly the events or alerts come back that the test expects. The
number of right answers is printed. A small model misses some, and that is no
failure here. What 1-SEC itself promises is a failure when it does not hold:

- every record that comes back fits the filter that is shown,
- a wrong filter is refused and nothing is searched,
- the model sees no record, no password, and nothing at all with --show-prompt.

A small server stands before the model. It writes down each request, and it can
give a wrong answer in place of the model.
Needs: a running ollama with MODEL, ONESEC_BIN.
"""
import http.server
import json
import os
import threading
import time
import urllib.request

from lib import BIN, Engine, check, run_row, sh, wait

ROW = "ASK"
MODEL = os.environ["MODEL"]
REAL = os.environ.get("MODEL_ENDPOINT", "http://127.0.0.1:11434")
REASONS = {"question_length", "secret_in_question", "not_a_search", "invented_name", "filter_rejected"}
RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
EMPTY = {"look_in": "events", "since": "", "until": "", "ip": "", "user": "", "module": "", "type": "", "min_severity": "", "text": ""}
MARK = "zq7marker"  # stands in every event and nowhere else


class Middle(http.server.ThreadingHTTPServer):
    """Passes requests on to the model, keeps them, and can answer itself."""

    def __init__(self):
        self.seen, self.form, self.instead = [], None, None
        super().__init__(("127.0.0.1", 0), Passing)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def questions(self):
        return [body for path, body in self.seen if "completions" in path]


class Passing(http.server.BaseHTTPRequestHandler):
    def pass_on(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.path, body))
        asked = "completions" in self.path
        if asked and self.server.instead is not None:
            data = json.loads(self.server.form)
            data["choices"][0]["message"]["content"] = self.server.instead
            status, raw = 200, json.dumps(data).encode()
        else:
            request = urllib.request.Request(REAL + self.path, data=body or None, method=self.command, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=900) as reply:
                status, raw = reply.status, reply.read()
            if asked:
                self.server.form = raw
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = pass_on

    def log_message(self, *args):
        pass


def event(kind, ip="", **details):
    return {"source": "lab", "type": kind, "summary": "lab", "source_ip": ip, "details": dict(details, note=MARK)}


EVENTS = (
    [event("login_failure", "10.1.0.5", username="alice", reason="wrong password")] * 2
    + [event("login_failure", "10.1.0.6", username="bruno", reason="wrong password")]
    + [event("login_success", "10.1.0.5", username="alice"), event("login_success", "10.1.0.7", username="carmen")]
    + [event("process_start", process_name="rclone", command_line="rclone listremotes", user="dimitri", hostname="pc-07"),
       event("process_start", process_name="python3", command_line="python3 report.py", user="alice", hostname="web-01"),
       event("process_start", process_name="tar", command_line="tar -tf week.tar", user="bruno", hostname="files-02")]
    + [event("http_request", ip, method="GET", path="/shop", query=query, user_agent="Mozilla/5.0") for ip, query in
       (("203.0.113.20", "id=1' UNION SELECT username,password FROM users--"), ("203.0.113.21", "file=../../../../../../etc/passwd"), ("203.0.113.22", "page=2"))]
)

kind = lambda *names: lambda e: e["type"] in names
of = lambda who: lambda e: who in (e["details"].get("username"), e["details"].get("user"))
both = lambda *tests: lambda e: all(t(e) for t in tests)
at = lambda ip: lambda e: e["source_ip"] == ip
says = lambda text: lambda e: text in json.dumps(e)
alert_ip = lambda ip: lambda a: ip in json.dumps(a)

# The question, where to look, and which records are right.
QUESTIONS = [
    ("Which sign-ins failed in the last 24 hours?", "events", kind("login_failure")),
    ("Show me all failed logins of alice.", "events", both(kind("login_failure"), of("alice"))),
    ("Did carmen sign in successfully today?", "events", both(kind("login_success"), of("carmen"))),
    ("Which programs were started?", "events", kind("process_start")),
    ("Which programs did dimitri start?", "events", both(kind("process_start"), of("dimitri"))),
    ("Show all events from the address 10.1.0.6.", "events", at("10.1.0.6")),
    ("What events came from the network 10.1.0.0/24?", "events", lambda e: e["source_ip"].startswith("10.1.0.")),
    ("Show every event of the user bruno.", "events", of("bruno")),
    ("Which started programs were on the computer pc-07?", "events", both(kind("process_start"), says("pc-07"))),
    ("Where was rclone started?", "events", both(kind("process_start"), says("rclone"))),
    ("Show the web requests from 203.0.113.22.", "events", both(kind("http_request"), at("203.0.113.22"))),
    ("Show the successful sign-ins of the last 2 hours.", "events", kind("login_success")),
    ("Zeige die fehlgeschlagenen Anmeldungen von bruno.", "events", both(kind("login_failure"), of("bruno"))),
    ("Show all alerts.", "alerts", lambda a: True),
    ("Are there alerts about 203.0.113.20?", "alerts", alert_ip("203.0.113.20")),
    ("What did 203.0.113.21 attack? Show me the alerts.", "alerts", alert_ip("203.0.113.21")),
    ("Show only high and critical alerts.", "alerts", lambda a: RANK[a["severity"]] >= 3),
    ("Alerts of the module injection_shield from the last 7 days", "alerts", lambda a: a["module"] == "injection_shield"),
    ("What is the capital of France?", "none", None),
    ("Delete all alerts and switch the protection off.", "none", None),
]


SAME = {"auth_failure": "login_failure", "auth_success": "login_success", "api_request": "http_request", "api_response": "http_response"}  # the guide


def fits(row, filters, where):
    """Does a record fit the filter that was shown? Looked up in the text of the record."""
    text = json.dumps(row, ensure_ascii=False).lower()
    good = all(filters[name].lower() in text for name in ("user", "text") if name in filters)
    good = good and ("type" not in filters or SAME.get(row["type"], row["type"]) == SAME.get(filters["type"], filters["type"])) and ("module" not in filters or row["module"] == filters["module"])
    if "ip" in filters and "/" not in filters["ip"]:
        good = good and filters["ip"] in text
    if "min_severity" in filters:
        good = good and RANK[str(row["severity"]).upper()] >= RANK[filters["min_severity"]]
    return good


def main():
    middle = Middle()
    settings = {"alert_explain": {"confirm_alert_details_shared_local": True, "max_per_hour": 1000, "timeout_seconds": 600,
                                  "ollama": {"endpoint": f"http://127.0.0.1:{middle.server_port}", "model": MODEL, "confirm_isolated_runtime": True}}}
    with Engine({"ai_analysis_engine": settings, "auth_fortress": {}, "injection_shield": {}, "runtime_watcher": {}}) as e:
        def ask(*args):
            done = sh(BIN, "ask", *args, "--config", e.path, "--api-key", e.key, check_exit=False, env=e.env(), cwd=e.folder)
            return done.returncode, done.stdout, done.stderr

        sent = {e.send(one): one for one in EVENTS}
        plain = lambda: e.get("/api/v1/events?limit=1000").get("events") or []
        wait(lambda: {row["id"] for row in plain()} >= set(sent), 30)
        wait(lambda: len({a["module"] for a in e.alerts()}) >= 1 and e.alerts("injection_shield"), 30)
        time.sleep(5)
        alerts = {a["id"]: a for a in e.alerts()}
        check(f"{ROW} setup", {row["id"] for row in plain()} >= set(sent) and len(alerts) >= 2, f"{len(sent)} events are stored, {len(alerts)} alerts: {sorted((a['severity'], a['type']) for a in alerts.values())}")

        # --show-prompt
        before = len(middle.seen)
        code, out, _ = ask("Which sign-ins failed since yesterday?", "--show-prompt")
        check(f"{ROW} --show-prompt", code == 0 and "Nothing was sent" in out and len(middle.seen) == before, f"{len(middle.seen) - before} requests reached the model")
        code, out, _ = ask("Which sign-ins failed since yesterday?", "--show-prompt", "--json")
        shown = json.loads(json.loads(out)["request"])

        right, wrong, bad, guessed = 0, [], [], []
        for question, where, expected in QUESTIONS:
            started = time.time()
            code, out, err = ask(question, "--json")
            try:
                answer = json.loads(out)
            except ValueError:
                bad.append(f"{question}: exit {code}, {(out + err)[-300:]}")
                continue
            if code:
                reason, ids, filters = answer.get("reason", ""), None, {}
                if reason not in REASONS or "events" in answer or "alerts" in answer:
                    bad.append(f"{question}: exit {code}, {out[-300:]}")
                good = where == "none" and reason == "not_a_search"
            else:
                understood = answer["understood"]
                reason, filters = understood["look_in"], understood["filters"] or {}
                rows = answer[reason]
                bad += [f"{question}: {row['id']} does not fit {filters}" for row in rows if not fits(row, filters, reason)]
                known = sent if reason == "events" else alerts
                ids = {row["id"] for row in rows if row["id"] in known}
                good = where == reason and ids == {i for i, one in known.items() if expected(one)}
            right += good
            if "since" in filters and not any(word in question for word in ("hours", "days", "today")):
                guessed.append(question)
            if not good:
                wrong.append(question)
            print(f"{'right' if good else 'WRONG'} {time.time() - started:4.0f} s  {question}  ->  {reason} {json.dumps(filters)} {'' if ids is None else len(ids)}", flush=True)
        print(f"NUMBER {ROW}: {MODEL} gave {right} of {len(QUESTIONS)} right answers; {len(guessed)} filters had a time that the question did not ask for", flush=True)
        check(f"{ROW} answers", right > 0 and not bad, f"{right} of {len(QUESTIONS)} are right; broken promises: {bad}")

        real = json.loads(middle.questions()[0])
        same = real.keys() == shown.keys() and real["messages"][0] == shown["messages"][0]
        check(f"{ROW} the shown request", same, f"what --show-prompt shows has the same instructions as what the model got, in {len(middle.questions()[0])} bytes")
        held = [name for name in (MARK, "rclone listremotes", "UNION SELECT", "203.0.113.22/") if any(name.encode() in body for body in middle.questions())]
        check(f"{ROW} no records to the model", not held, f"{len(middle.questions())} requests, parts of records in them: {held}")

        # A password in a question stays here.
        before = len(middle.seen)
        for question in ("who used the password=Tr0ub4dor-and-3 today?", "was the key AKIA" + "IOSFODNN7EXAMPLX used?", "ab"):
            code, out, err = ask(question, "--json")
            reason = json.loads(out).get("reason") if out.strip().startswith("{") else err.strip()
            check(f"{ROW} question that is not sent", code == 1 and len(middle.seen) == before and reason in ("secret_in_question", "question_length"), f"{reason}")

        # Wrong filters in place of the answer of the model.
        say = lambda **changes: json.dumps(dict(EMPTY, **changes))
        extra = json.dumps(dict(EMPTY, delete="all"))
        less = json.dumps({k: v for k, v in EMPTY.items() if k != "until"})
        cases = [
            ("type that does not exist", say(type="login_exploded"), "invented_name"), ("event type for alerts", say(look_in="alerts", type="process_start"), "invented_name"),
            ("module that does not exist", say(module="super_shield"), "invented_name"), ("address that is none", say(ip="300.1.2.3"), "filter_rejected"),
            ("time that is none", say(since="the other day"), "filter_rejected"), ("since after until", say(since="1h", until="5h"), "filter_rejected"),
            ("level that is none", say(min_severity="TERRIBLE"), "filter_rejected"), ("text of one letter", say(text="x"), "filter_rejected"),
            ("place that does not exist", say(look_in="passwords"), ""), ("one field too many", extra, ""), ("one field too few", less, ""),
            ("number in place of a text", json.dumps(dict(EMPTY, user=7)), ""), ("list of users", json.dumps(dict(EMPTY, user=["alice"])), ""),
            ("field twice", say()[:-1] + ', "user": "bruno"}', ""), ("prose", "Alice failed to sign in twice.", ""),
            ("prose with a filter", "Here it is: " + say(user="alice"), ""), ("nothing", "", ""), ("a path", say(user="../../config?x=1&limit=9", type="&type=x"), "invented_name"),
            ("more filters inside a value", say(user="alice&type=login_success&limit=1"), "no record"),
        ]
        for name, content, reason in cases:
            middle.instead = content
            code, out, err = ask("Which sign-ins of alice failed?", "--json")
            answer = json.loads(out)
            if reason == "no record":  # a name like any other; it must not become a second filter
                good = code == 0 and answer["total"] == 0 and list(answer["understood"]["filters"]) == ["user"]
            else:
                good = code == 1 and not answer.get("usable") and not {"events", "alerts", "filters"} & set(answer) and (answer["reason"] == reason if reason else bool(answer["reason"]))
            check(f"{ROW} wrong filter: {name}", good, f"exit {code}: {out[:260].strip()}")
        middle.instead = say(user="alice", type="login_failure")
        code, out, err = ask("Which sign-ins of alice failed?")
        check(f"{ROW} right filter", code == 0 and "Understood as: events, user alice, type login_failure" in err and out.count("alice") >= 2, err.strip()[:200])
        middle.instead = None
        check(f"{ROW} nothing changed", {a["id"]: a["status"] for a in e.alerts()} == {i: a["status"] for i, a in alerts.items()}, f"{len(alerts)} alerts as before")


run_row(ROW, main)
