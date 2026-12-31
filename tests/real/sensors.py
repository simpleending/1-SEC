"""C01: two engines on two sides of a network link; a sensor enrolled, used, rotated and revoked.

The central engine listens with TLS on one end of a veth pair. The sensor is
curl in a second network namespace, where a second engine also runs.

Needs root, openssl, curl, ONESEC_BIN.
"""
import json
import os
import tempfile

from lib import Engine, check, run_row, sh, wait

ROW = "C01"
WORK = tempfile.mkdtemp(prefix="c01-")
CENTRAL, EDGE = "10.90.0.1", "10.90.0.2"


def certificate(address):
    key, cert = os.path.join(WORK, address + ".key"), os.path.join(WORK, address + ".pem")
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
       "-subj", "/CN=engine", "-addext", f"subjectAltName=IP:{address}", "-keyout", key, "-out", cert)
    return cert, key


def network():
    sh("ip", "netns", "add", "edge")
    sh("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
    sh("ip", "link", "set", "veth1", "netns", "edge")
    sh("ip", "addr", "add", CENTRAL + "/24", "dev", "veth0")
    sh("ip", "link", "set", "veth0", "up")
    for args in (("link", "set", "lo", "up"), ("link", "set", "veth1", "up"), ("addr", "add", EDGE + "/24", "dev", "veth1")):
        sh("ip", "netns", "exec", "edge", "ip", *args)


def from_edge(engine, token, method, path, body=None, host=None):
    """One request made by curl inside the edge namespace, verifying the engine's certificate."""
    command = ["ip", "netns", "exec", "edge", "curl", "-sS", "--max-time", "15", "-X", method, "-w", "\n%{http_code}",
               "-H", f"Authorization: Bearer {token}", "-H", "Content-Type: application/json"]
    if engine.tls:
        command += ["--cacert", engine.tls[0]]
    if body is not None:
        command += ["--data", json.dumps(body)]
    text, status = sh(*command, engine.url(path).replace(engine.host, host or engine.host, 1)).stdout.rsplit("\n", 1)
    return int(status), text.strip()[:200]


def failure(number=0, **extra):
    return dict({"module": "endpoint", "type": "auth_failure", "summary": "failed login", "source_ip": "203.0.113.9",
                 "details": {"username": f"user{number}"}}, **extra)


def main():
    network()
    sensors = lambda name, **extra: {"sensors": dict({"enabled": True, "state_dir": os.path.join(WORK, name)}, **extra)}
    state = os.path.join(WORK, "central")
    os.mkdir(state)
    central = Engine(extra=sensors("central-sensors", require_sensor_ingest=True), folder=state, host=CENTRAL, tls=certificate(CENTRAL), name="central")
    other = Engine(extra=sensors("edge-sensors", require_sensor_ingest=True), folder=tempfile.mkdtemp(dir=WORK), host=EDGE, tls=certificate(EDGE),
                   netns="edge", name="edge")
    with central, other:
        def enroll(engine, name):
            status, body = engine.api("POST", "/api/v1/sensors", {"id": name, "host_id": name + ".test",
                                                                  "scopes": [{"module": "endpoint", "type": "auth_failure"}]})
            if status not in (200, 201):
                raise RuntimeError(f"enrollment of {name} answered {status}: {body}")
            return body["token"]

        def expect(label, got, allowed):
            check(ROW, got[0] in allowed, f"{label}: HTTP {got[0]}" + ("" if got[0] == 202 else f" {got[1]}"))

        def post(token, event=None, engine=central):
            return from_edge(engine, token, "POST", "/api/v1/events", event or failure())

        token, second = enroll(central, "edge-01"), enroll(central, "edge-02")
        codes = [post(token, failure(n))[0] for n in range(12)]
        check(ROW, codes == [202] * 12, f"enrolled sensor posts 12 failed logins over TLS from the other namespace: {sorted(set(codes))}")
        found = wait(lambda: [a for a in central.alerts("auth_fortress") if a.get("sensor")], 20)
        check(ROW, found and found[0]["sensor"].get("sensor_id") == "edge-01",
              f"the detection names the sensor: {[(a['type'], a['sensor'].get('sensor_id'), a['sensor'].get('host_id')) for a in found][:2]}")
        expect("an event type outside its scope", post(token, failure(type="login_success")), (403,))
        expect("a claim to be another host", post(token, failure(details={"username": "a", "host_id": "database.test"})), (400, 403))
        expect("the sensor credential reads alerts", from_edge(central, token, "GET", "/api/v1/alerts"), (401, 403))
        expect("the sensor credential enrolls a sensor", from_edge(central, token, "POST", "/api/v1/sensors", {
            "id": "intruder", "host_id": "x.test", "scopes": [{"module": "endpoint", "type": "auth_failure"}]}), (401, 403))
        expect("the shared key posts while sensor ingest is required", post(central.key), (403,))
        expect("this credential at the second engine", post(token, engine=other), (401, 403))
        theirs = enroll(other, "edge-01")
        expect("the second engine accepts its own sensor", post(theirs, engine=other), (202,))
        expect("the second engine's credential at the first", post(theirs), (401, 403))

        status, body = central.api("POST", "/api/v1/sensors/edge-01/rotate")
        rotated = body.get("token") if status == 200 else None
        check(ROW, rotated and rotated != token, f"rotation answered {status} with a new token")
        expect("the old token after rotation", post(token), (401, 403))
        expect("the new token after rotation", post(rotated), (202,))
        status, _ = central.api("POST", "/api/v1/sensors/edge-01/revoke")
        check(ROW, status == 200, f"revocation answered {status}")
        expect("the revoked sensor", post(rotated), (401, 403))
        expect("the other sensor still works", post(second), (202,))
        status, listing = central.api("GET", "/api/v1/sensors")
        text = json.dumps(listing)
        check(ROW, status == 200 and "edge-01" in text and "edge-02" in text and rotated not in text and second not in text,
              f"sensor list answered {status}, names both sensors and holds no token")

        central.stop()
        central.start()
        expect("the revoked sensor after a restart", post(rotated), (401, 403))
        expect("the other sensor after a restart", post(second), (202,))
        status, body = central.api("POST", "/api/v1/sensors", {"id": "edge-01", "host_id": "edge-01.test",
                                                               "scopes": [{"module": "endpoint", "type": "auth_failure"}]})
        check(ROW, 400 <= status < 500, f"enrolling the revoked ID again answered {status}: {json.dumps(body)[:160]}")

    # Without TLS: managed over loopback, then reached from the other side of the link.
    plain = Engine(extra=sensors("plain-sensors"), folder=tempfile.mkdtemp(dir=WORK), host="0.0.0.0", name="plain")
    with plain:
        status, body = plain.api("POST", "/api/v1/sensors", {"id": "edge-01", "host_id": "edge-01.test",
                                                             "scopes": [{"module": "endpoint", "type": "auth_failure"}]})
        if status not in (200, 201):
            raise RuntimeError(f"enrollment answered {status}: {body}")
        expect("a sensor credential over plain HTTP from another host",
               from_edge(plain, body["token"], "POST", "/api/v1/events", failure(), host=CENTRAL), (403,))
        expect("the shared key over plain HTTP from another host", from_edge(plain, plain.key, "GET", "/api/v1/alerts", host=CENTRAL), (403,))


run_row(ROW, main)
