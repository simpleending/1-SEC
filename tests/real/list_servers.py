"""M01: threat lists from a real TAXII 2.1 server and a real MISP.

python list_servers.py taxii: needs ONESEC_BIN and MEDALLION, the reference server.
python list_servers.py misp: needs ONESEC_BIN, a MISP on port 80 and its key in MISP_KEY.
socat puts TLS in front of both, because 1-SEC takes lists only over https.
"""
import base64
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from lib import Engine, check, free_port, run_row, sh, wait

ROW = "M01"
OFFICE = "10.77.0.5"
COLLECTION = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
TAXII = "application/taxii+json;version=2.1"


def certificate(folder):
    cert, key = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lists.test",
       "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert)
    return cert, key


def tls_front(cert, key, target):
    port = free_port()
    return port, subprocess.Popen(["socat", f"OPENSSL-LISTEN:{port},bind=127.0.0.1,reuseaddr,fork,cert={cert},key={key},verify=0", f"TCP:127.0.0.1:{target}"])


def call(address, body=None, headers=None, method=None):
    request = urllib.request.Request(address, data=None if body is None else json.dumps(body).encode(), headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return answer.status, answer.read().decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")


def feed(engine):
    for module in engine.get("/api/v1/modules")["modules"]:
        text = json.dumps(module)
        if "network_guardian" in text:
            found = search(module)
            if found:
                return found
    return {}


def search(value):
    """The first list in the status of the module."""
    if isinstance(value, dict):
        if "Active" in value and "Indicators" in value:
            return value
        value = list(value.values())
    if isinstance(value, list):
        for part in value:
            if found := search(part):
                return found
    return None


def compare(engine, listed, other):
    """Every listed thing raises an alert and nothing else does."""
    for kind, text in listed + other:
        event = {"source": "lab", "severity": "INFO", "summary": "seen", "source_ip": OFFICE}
        if kind == "name":
            event.update(type="dns_query", details={"domain": text, "query_type": "A"})
        else:
            event.update(type="network_connection", dest_ip=text, details={"dest_port": 443})
        engine.send(event)
    wait(lambda: len(engine.alerts("network_guardian", "threat_feed_match")) >= len(listed), 20)
    time.sleep(2)
    told = json.dumps(engine.alerts("network_guardian", "threat_feed_match"))
    check(ROW, all(text in told for _, text in listed), f"alerts for {[t for _, t in listed]}")
    check(ROW, not any(text in told for _, text in other), f"no alert for {[t for _, t in other]}")


def start(entry, **env):
    os.environ.update(env)
    return Engine({"network_guardian": {"threat_feed": {"downloads": [entry]}}})


def indicator(pattern, **more):
    return {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": "2026-12-01T00:00:00.000Z", "modified": "2026-12-01T00:00:00.000Z",
            "pattern": pattern, "pattern_type": "stix", "valid_from": "2026-12-01T00:00:00Z", "indicator_types": ["malicious-activity"], **more}


def taxii():
    folder = tempfile.mkdtemp(prefix="taxii-")
    data, config, port = os.path.join(folder, "data.json"), os.path.join(folder, "config.json"), free_port()
    root = f"http://127.0.0.1:{port}/trustgroup1/"
    with open(data, "w") as f:
        json.dump({"/discovery": {"title": "test", "default": root, "api_roots": [root]},
                   "trustgroup1": {"information": {"title": "test", "versions": [TAXII], "max_content_length": 9765625}, "status": [],
                                   "collections": [{"id": COLLECTION, "title": "indicators", "can_read": True, "can_write": True,
                                                    "media_types": ["application/stix+json;version=2.1"], "objects": [], "manifest": []}]}}, f)
    password = uuid.uuid4().hex
    with open(config, "w") as f:
        json.dump({"backend": {"module": "medallion.backends.memory_backend", "module_class": "MemoryBackend", "filename": data}, "users": {"reader": password}, "taxii": {"max_page_size": 3}}, f)
    server = subprocess.Popen([os.environ["MEDALLION"], "--host", "127.0.0.1", "--port", str(port), config])
    sign_in = {"Authorization": "Basic " + base64.b64encode(f"reader:{password}".encode()).decode(), "Accept": TAXII, "Content-Type": TAXII}

    def up():
        try:
            return call(f"http://127.0.0.1:{port}/taxii2/", headers=sign_in)[0] == 200
        except OSError:
            return False
    check(ROW, wait(up, 60), "the TAXII reference server answers")
    objects = [indicator(f"[ipv4-addr:value = '45.9.148.{n}']") for n in range(1, 8)]
    objects += [indicator("[domain-name:value = 'bad-one.example' OR domain-name:value = 'bad-two.example']"), indicator("[ipv4-addr:value = '45.9.149.1']", revoked=True),
                indicator("[process:name = 'x']"),
                {"type": "malware", "spec_version": "2.1", "id": f"malware--{uuid.uuid4()}", "created": "2026-12-01T00:00:00.000Z", "modified": "2026-12-01T00:00:00.000Z",
                 "name": "x", "is_family": False}]
    for one in objects: # one request each, so that the server gives each its own time
        code, text = call(f"{root}collections/{COLLECTION}/objects/", {"objects": [one]}, sign_in)
        if code != 202:
            raise RuntimeError(f"the server refused an object with {code}: {text}")
    cert, key = certificate(folder)
    front, proxy = tls_front(cert, key, port)
    try:
        address = f"https://localhost:{front}/trustgroup1/collections/{COLLECTION}/"
        with start({"url": address, "kind": "taxii", "token_env": "TAXII_LOGIN", "auth": "basic", "ca_file": cert}, TAXII_LOGIN=f"reader:{password}") as engine:
            got = wait(lambda: (f := feed(engine)) and f["Active"] >= 9 and f, 40) or feed(engine)
            check(ROW, got.get("Active") == 9 and got.get("Revoked") == 1 and got.get("Unsupported") == 1, f"7 addresses and 2 names over several pages, 1 withdrawn, 1 of another kind: {got}")
            compare(engine, [("address", "45.9.148.1"), ("address", "45.9.148.7"), ("name", "bad-two.example")], [("address", "45.9.149.1"), ("name", "good-one.example")])
        with start({"url": address, "kind": "taxii", "token_env": "TAXII_LOGIN", "auth": "basic", "ca_file": cert}, TAXII_LOGIN="reader:wrong") as engine:
            told = wait(lambda: engine.alerts("network_guardian", "threat_feed_download_failed"), 30)
            check(ROW, told and "401" in told[0]["description"] and "wrong" not in json.dumps(told), f"a wrong password is told: {told and told[0]['description']}")
    finally:
        proxy.terminate()
        server.terminate()


def misp():
    key = os.environ["MISP_KEY"]
    headers = {"Authorization": key, "Accept": "application/json", "Content-Type": "application/json"}

    def ask(path, body=None, method=None):
        code, text = call("http://localhost" + path, body, headers, method)
        if code != 200:
            raise RuntimeError(f"MISP answered {path} with {code}: {text[:400]}")
        return json.loads(text)

    def up():
        try:
            return "version" in ask("/servers/getVersion")
        except (OSError, RuntimeError, ValueError):
            return False
    check(ROW, wait(up, 600, 5), "MISP answers the key")
    print("MISP", ask("/servers/getVersion")["version"], flush=True)
    today = datetime.date.today().isoformat()

    def event(attributes):
        made = ask("/events/add", {"Event": {"info": "test", "date": today, "distribution": 0, "threat_level_id": 2, "analysis": 2,
                                             "Attribute": [{"type": t, "category": c, "value": v, "to_ids": ids} for t, c, v, ids in attributes]}})["Event"]
        if len(made["Attribute"]) != len(attributes):
            raise RuntimeError(f"MISP took {len(made['Attribute'])} of {len(attributes)} attributes")
        return made["id"]

    published = event([("ip-dst", "Network activity", "45.9.148.7", True), ("domain", "Network activity", "bad-one.example", True), ("hostname", "Network activity", "www.bad-two.example", True),
                       ("md5", "Payload delivery", "a1" * 16, True), ("sha256", "Payload delivery", "b2" * 32, True),
                       ("ip-dst", "Network activity", "45.9.148.8", False), ("url", "Network activity", "http://bad-three.example/x", True)])
    event([("ip-dst", "Network activity", "45.9.148.9", True)]) # never published
    ask(f"/events/publish/{published}", {}, "POST")
    check(ROW, wait(lambda: ask(f"/events/view/{published}")["Event"]["published"], 180, 3), "MISP published the event")

    folder = tempfile.mkdtemp(prefix="misp-")
    cert, own = certificate(folder)
    front, proxy = tls_front(cert, own, 80)
    try:
        entry = {"url": f"https://localhost:{front}", "kind": "misp", "token_env": "MISP_LIST_KEY", "ca_file": cert}
        with start(entry, MISP_LIST_KEY=key) as engine:
            got = wait(lambda: (f := feed(engine)) and f["Active"] >= 5 and f, 60) or feed(engine)
            check(ROW, got.get("Active") == 5, f"the 5 published entries for detection that 1-SEC can compare: {got}")
            compare(engine, [("address", "45.9.148.7"), ("name", "bad-one.example")], [("address", "45.9.148.8"), ("address", "45.9.148.9"), ("name", "bad-three.example")])
        with start(entry, MISP_LIST_KEY="0" * 40) as engine:
            told = wait(lambda: engine.alerts("network_guardian", "threat_feed_download_failed"), 60)
            check(ROW, told and "403" in told[0]["description"], f"a wrong key is told: {told and told[0]['description']}")
    finally:
        proxy.terminate()


if __name__ == "__main__":
    run_row(ROW, {"taxii": taxii, "misp": misp}[sys.argv[1]])
