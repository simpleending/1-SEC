"""OUT-SEARCH: alerts stored by a real OpenSearch with its security plugin and TLS.

The server is the official container with its own demo certificates; its root
certificate is the output's ca_file. OpenSearch is Apache-2.0 licensed, so no
licence is accepted anywhere.

Needs docker, openssl, OS_IMAGE (pinned by digest) and ONESEC_BIN.
"""
import base64
import json
import os
import secrets
import shutil
import ssl
import tempfile
import time
import urllib.error
import urllib.request

from lib import check, run_row, sh, wait
from out_common import Source, make_ca

ROW = "OUT-SEARCH"
IMAGE = os.environ["OS_IMAGE"]
INDEX = "1sec-alerts"
PASSWORD = "Aa1!" + secrets.token_urlsafe(24)
WRONG = "Aa1!" + secrets.token_urlsafe(24)
WORK = tempfile.mkdtemp(prefix="search-")
CA = os.path.join(WORK, "root-ca.pem")


def server(method, path):
    """Ask the server as its administrator, checking its certificate."""
    request = urllib.request.Request("https://localhost:9200" + path, method=method)
    request.add_header("Authorization", "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode())
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA)))
    try:
        with opener.open(request, timeout=20) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, {}


def healthy():
    try:
        return server("GET", "/_cluster/health?wait_for_status=yellow&timeout=10s")[0] == 200
    except (OSError, ValueError):
        return False


def up():
    if not wait(healthy, 240, 2):
        raise RuntimeError("OpenSearch did not become healthy: " + sh("docker", "logs", "--tail", "60", "search").stdout[-3000:])


def documents(index=INDEX):
    """id -> (version, source). An index that does not exist yet holds nothing."""
    server("POST", f"/{index}/_refresh")
    status, body = server("GET", f"/{index}/_search?size=1000&version=true")
    if status == 404:
        return {}
    if status != 200:
        raise RuntimeError(f"search answered {status}")
    return {hit["_id"]: (hit["_version"], hit["_source"]) for hit in body["hits"]["hits"]}


def holds(engine):
    ids = {a["id"] for a in engine.alerts()}
    return ids <= set(documents())


def every_alert(engine, row, what, timeout=240):
    """Every alert the engine raised is one document, and there is no other."""
    started = time.monotonic()
    wait(lambda: holds(engine), timeout, 3)
    time.sleep(2)
    alerts = {a["id"]: a for a in engine.alerts()}
    docs = documents()
    different = [i for i, a in alerts.items() if i in docs and (
        docs[i][1]["title"] != a["title"] or docs[i][1]["description"] != a["description"]
        or docs[i][1]["@timestamp"] != a["timestamp"] or docs[i][0] != 1)]
    s = engine.outputs()["search"]
    check(row, alerts and set(alerts) == set(docs) and not different and not s["failed"] and not s["dropped"],
          f"{what}: {len(alerts)} alerts, {len(docs)} documents, {len(set(alerts) - set(docs))} missing, "
          f"{len(set(docs) - set(alerts))} extra, {len(different)} differ, failed {s['failed']}, after {time.monotonic() - started:.0f}s")


def files_holding(folder, password):
    needles = (password.encode(), base64.b64encode(f"admin:{password}".encode()))
    found = []
    for directory, _, names in os.walk(folder):
        for name in names:
            with open(os.path.join(directory, name), "rb") as f:
                data = f.read()
            if any(needle in data for needle in needles):
                found.append(name)
    return found


def main():
    sh("docker", "run", "-d", "--name", "search", "-p", "127.0.0.1:9200:9200",
       "-e", "discovery.type=single-node", "-e", f"OPENSEARCH_INITIAL_ADMIN_PASSWORD={PASSWORD}",
       "-e", "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g", "-e", "cluster.routing.allocation.disk.threshold_enabled=false", IMAGE)
    wait(lambda: sh("docker", "cp", "search:/usr/share/opensearch/config/root-ca.pem", CA, check_exit=False).returncode == 0, 60)
    up()
    print("server: " + json.dumps(server("GET", "/")[1]["version"]), flush=True)
    other_ca, _, _ = make_ca(WORK, tag="other-")
    output = {"name": "search", "type": "elasticsearch", "url": "https://localhost:9200", "auth": "basic",
              "token_env": "OS_AUTH", "ca_file": CA}
    bad = dict(output, name="wrong-ca", ca_file=other_ca, index="wrong-ca")
    folder = os.path.join(WORK, "engine")
    os.makedirs(folder)

    os.environ["OS_AUTH"] = f"admin:{WRONG}"
    engine = Source(folder, [output, bad])
    with engine:
        engine.raise_alerts(3, "high")
        engine.raise_alerts(1, "critical", hostile=True)
        count = len(engine.alerts())
        time.sleep(20)
        s = engine.outputs()["search"]
        check(f"{ROW}-wrong-password", healthy() and not documents() and s["sent"] == 0 and s["failed"] == 0
              and s["waiting"] >= count and "401" in s["last_error"],
              f"{count} alerts, {len(documents())} documents, waiting {s['waiting']}, failed {s['failed']}, error {s['last_error']!r}")

    os.environ["OS_AUTH"] = f"admin:{PASSWORD}"
    engine.config["alerts"]["outputs"] = [output, bad]
    with engine:
        every_alert(engine, f"{ROW}-password-corrected", "engine restarted with the right password")
        engine.raise_alerts(4, "medium")
        engine.raise_alerts(1, "high", hostile=True)
        every_alert(engine, f"{ROW}-every-alert", "more alerts while the server is up", 60)
        hostile = [a for a in engine.alerts() if "\n" in a["description"] or "|" in a["title"]]
        docs = documents()
        check(f"{ROW}-hostile-text", len(hostile) >= 4 and all(docs[a["id"]][1]["title"] == a["title"] for a in hostile),
              f"{len(hostile)} alerts with line breaks or pipes, each one document with the same text")
        s = engine.outputs()["wrong-ca"]
        check(f"{ROW}-wrong-ca", not documents("wrong-ca") and s["sent"] == 0 and "certificate" in s["last_error"],
              f"output with another CA: {len(documents('wrong-ca'))} documents, sent {s['sent']}, error {s['last_error'][-120:]!r}")
    # The second output has done its part; its waiting alerts are left behind.
    engine.config["alerts"]["outputs"] = [output]

    spool = os.path.join(folder, "deliveries", "outputs", "search")
    copy = os.path.join(WORK, "spool-copy")
    with engine:
        sh("docker", "stop", "search")
        raised = {a["id"] for a in engine.raise_alerts(5, "high")}
        time.sleep(8)
        s = engine.outputs()["search"]
        check(f"{ROW}-server-down", not healthy() and s["waiting"] >= len(raised) and s["failed"] == 0,
              f"server stopped, {len(raised)} alerts raised, waiting {s['waiting']}, error {s['last_error'][:120]!r}")
        shutil.copytree(spool, copy)  # the engine's own stored deliveries
        sh("docker", "start", "search")
        up()
        every_alert(engine, f"{ROW}-server-back", "server started again")
        count = len(documents())

    # A repeat, as after a crash between the server's answer and the removal of
    # the stored delivery: the engine's stored files are put back and sent again.
    shutil.copytree(copy, spool, dirs_exist_ok=True)
    stored = sum(len(names) for _, _, names in os.walk(copy))
    with engine:
        wait(lambda: engine.outputs()["search"]["sent"] >= len(raised), 90, 2)
        time.sleep(3)
        s, docs = engine.outputs()["search"], documents()
        check(f"{ROW}-repeat", stored >= len(raised) and s["sent"] >= len(raised) and s["failed"] == 0
              and len(docs) == count and all(docs[i][0] == 1 for i in raised),
              f"{len(raised)} stored deliveries sent a second time (sent {s['sent']}, failed {s['failed']}): "
              f"{count} documents before, {len(docs)} after, versions {sorted({docs[i][0] for i in raised if i in docs})}")

        sh("docker", "stop", "search")
        engine.raise_alerts(5, "critical")
        time.sleep(3)
    with engine:
        sh("docker", "start", "search")
        up()
        every_alert(engine, f"{ROW}-engine-restart", "server down across an engine restart")

    leaked = files_holding(folder, PASSWORD) + files_holding(folder, WRONG)
    # The engine's own settings file holds no password either: only the variable's name.
    check(f"{ROW}-password-not-stored", not leaked, f"files in the engine's folder holding a password: {leaked}")


try:
    run_row(ROW, main)
finally:
    sh("docker", "rm", "-f", "search", check_exit=False)
