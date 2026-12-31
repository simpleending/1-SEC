"""Shared by the output tests: real alerts from the engine, and a private CA.

Alerts come from the engine itself. The operator's own Sigma rules give exact
severities and hostile titles; a reported known-bad hash whose path holds line
breaks gives a hostile description.
"""
import hashlib
import json
import os
import subprocess
import time
import uuid

from lib import Engine, sh, wait

LEVELS = ("low", "medium", "high", "critical")
# A title as an operator or a copied public rule could hold it.
HOSTILE_TITLE = ("Hostile | a=b \\ \t tab\r\nCEF:0|1-SEC|1-SEC|9|forged|Forged record|10|msg=x\u2028"
                 "<134>1 2027-01-01T00:00:00Z forged 1sec 1 forged - end")
# A file name as a person on the computer could choose it.
HOSTILE_PATH = ("/tmp/x\r\nCEF:0|1-SEC|1-SEC|1|forged|Forged alert|10|src=6.6.6.6\n"
                "<130>1 2027-01-01T00:00:00Z forged 1sec 1 forged - {\"id\":\"forged\"}\n.\n\ta=b|c\\d")
BAD_BYTES = b"1-SEC output test: a harmless file on a list\n"


def make_ca(folder, names="DNS:localhost,IP:127.0.0.1", tag=""):
    """A private CA and a server certificate, made by openssl on this computer."""
    path = lambda name: os.path.join(folder, tag + name)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={tag}test-ca",
       "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
       "-keyout", path("ca.key"), "-out", path("ca.pem"))
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
       "-keyout", path("server.key"), "-out", path("server.csr"))
    with open(path("server.ext"), "w") as f:
        f.write(f"subjectAltName={names}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
    sh("openssl", "x509", "-req", "-days", "2", "-in", path("server.csr"), "-CA", path("ca.pem"),
       "-CAkey", path("ca.key"), "-CAcreateserial", "-extfile", path("server.ext"), "-out", path("server.pem"))
    return path("ca.pem"), path("server.pem"), path("server.key")


class Source(Engine):
    """An engine whose alerts the test controls, with the outputs under test."""

    def __init__(self, folder, outputs, name="engine"):
        rules = os.path.join(folder, "rules")
        os.makedirs(rules, exist_ok=True)
        titles = {level: f"Marked file {level}" for level in LEVELS}
        titles["hostile"] = HOSTILE_TITLE
        for number, (key, title) in enumerate(titles.items()):
            rule = {"title": title, "id": str(uuid.UUID(int=number + 1)), "level": key if key in LEVELS else "high",
                    "logsource": {"product": "1sec", "service": "file_change"},
                    "detection": {"sel": {"path|contains": f"/mark-{key}/"}, "condition": "sel"}}
            with open(os.path.join(rules, f"{key}.yml"), "w", encoding="utf-8") as f:
                json.dump(rule, f)  # JSON is YAML
        known = os.path.join(folder, "known.txt")
        with open(known, "w") as f:
            f.write(hashlib.sha256(BAD_BYTES).hexdigest() + " Output-Test-File\n")
        watcher = {"process_monitor": False, "realtime_enabled": False, "known_bad_files": {"lists": [known]}}
        super().__init__({"runtime_watcher": watcher}, folder=folder, name=name, extra={
            "rules": {"paths": [rules]},
            "alerts": {"delivery_dir": os.path.join(folder, "deliveries"), "outputs": outputs}})

    def post(self, path, **details):
        return self.send({"source": "real_test", "module": "external", "type": "file_change", "severity": "INFO",
                          "summary": "a file changed", "details": dict(path=path, action="modified", **details)})

    def raise_alerts(self, count, level="high", hostile=False):
        """Ask for count alerts and return the new ones as the API shows them."""
        before = {a["id"] for a in self.alerts()}
        for _ in range(count):
            self.post(f"/srv/data/mark-{level}/{uuid.uuid4().hex}")
        if hostile:
            self.post(f"/srv/data/mark-hostile/{uuid.uuid4().hex}")
            self.post(HOSTILE_PATH + uuid.uuid4().hex, hash=hashlib.sha256(BAD_BYTES).hexdigest())
            count += 2
        new = lambda: [a for a in self.alerts() if a["id"] not in before]
        wait(lambda: len(new()) >= count, 40)
        time.sleep(1)
        found = new()
        if len(found) < count:
            raise RuntimeError(f"asked for {count} alerts, the engine raised {len(found)}: {self.tail()}")
        return found

    def outputs(self):
        return {row["name"]: row for row in self.get("/api/v1/enforce/webhooks/stats").get("outputs") or []}


def read_lines(path):
    """Split on line feeds only: U+2028 and friends stay inside their record."""
    try:
        with open(path, "rb") as f:
            return [line.decode("utf-8", "replace") for line in f.read().split(b"\n") if line]
    except FileNotFoundError:
        return []


def kill(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(10)
