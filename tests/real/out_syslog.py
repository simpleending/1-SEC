"""OUT-SYSLOG: alerts received by a real rsyslog or syslog-ng.

Usage: out_syslog.py rsyslog|syslog-ng. Needs root, openssl, the receiver and
ONESEC_BIN. The receiver is this script's own process with its own settings.
"""
import json
import os
import re
import socket
import subprocess
import sys
import time

from lib import check, run_row, wait
from out_common import Source, kill, make_ca, read_lines

SERVER = sys.argv[1]
ROW = "OUT-SYSLOG-" + SERVER
# The receivers' AppArmor profiles allow /var/log.
WORK = "/var/log/onesec-out"
FORMATS = ("cef", "leef", "json")
# name, protocol, framing
TRANSPORTS = (("udp", "udp", None), ("tcp-octet", "tcp", "octet"), ("tcp-newline", "tcp", "newline"),
              ("tls-octet", "tls", "octet"), ("tls-newline", "tls", "newline"))
# (port, protocol, framing) for every listener of the receiver
MATRIX = {(fmt, name): (5100 + 10 * f + t, proto, framing)
          for f, fmt in enumerate(FORMATS) for t, (name, proto, framing) in enumerate(TRANSPORTS)}
WRONG = {"wrong-ca": (5190, "tls", "octet"), "wrong-name": (5191, "tls", "octet")}
KEPT = {name: (5200 + t, proto, framing) for t, (name, proto, framing) in enumerate(TRANSPORTS[1:])}
LISTENERS = list(MATRIX.values()) + list(WRONG.values()) + list(KEPT.values())
PRI = {"CRITICAL": 130, "HIGH": 131, "MEDIUM": 132, "LOW": 133, "INFO": 134}
HEADER = re.compile(r"^<(\d+)>1 (\d{4}-\d\d-\d\dT[\d:.]+Z) (\S+) 1sec (\d+) (\S+) - (.*)$")


def log_of(port):
    return f"{WORK}/{port}.log"


class Receiver:
    def __init__(self, ca, cert, key):
        self.proc = None
        self.conf = f"{WORK}/{SERVER}.conf"
        with open(self.conf, "w") as f:
            f.write(getattr(self, SERVER.replace("-", "_"))(ca, cert, key))

    def rsyslog(self, ca, cert, key):
        lines = [f'global(workDirectory="{WORK}" maxMessageSize="64k" parser.escapeControlCharactersOnReceive="off"',
                 f' defaultNetstreamDriverCAFile="{ca}" defaultNetstreamDriverCertFile="{cert}" defaultNetstreamDriverKeyFile="{key}")',
                 'module(load="imudp")', 'module(load="imtcp")', 'template(name="raw" type="string" string="%rawmsg%\\n")']
        for port, proto, _ in LISTENERS:
            lines.append(f'ruleset(name="r{port}") {{ action(type="omfile" file="{log_of(port)}" template="raw") }}')
            tls = ' streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="anon"' if proto == "tls" else ""
            lines.append(f'input(type="{"imudp" if proto == "udp" else "imtcp"}" port="{port}" ruleset="r{port}"{tls})')
        lines.append(f'*.* action(type="omfile" file="{WORK}/receiver-internal.log")')
        return "\n".join(lines) + "\n"

    def syslog_ng(self, ca, cert, key):
        lines = ["@version: 4.3", "options { keep-hostname(yes); log-msg-size(65536); flush-lines(1); };"]
        tls = f' tls(key-file("{key}") cert-file("{cert}") peer-verify(optional-untrusted))'
        for port, proto, framing in LISTENERS:
            driver = "syslog" if framing == "octet" else "network"  # syslog() reads octet counting
            lines += [f'source s{port} {{ {driver}(ip("0.0.0.0") transport("{proto}") port({port}) flags(no-parse)'
                      f'{tls if proto == "tls" else ""}); }};',
                      f'destination d{port} {{ file("{log_of(port)}" template("${{MSG}}\\n")); }};',
                      f"log {{ source(s{port}); destination(d{port}); }};"]
        return "\n".join(lines) + "\n"

    def start(self):
        if SERVER == "rsyslog":
            command = ["rsyslogd", "-n", "-f", self.conf, "-i", f"{WORK}/rsyslog.pid"]
        else:
            command = ["syslog-ng", "-F", "-f", self.conf, "-R", f"{WORK}/ng.persist", "-c", f"{WORK}/ng.ctl",
                       "-p", f"{WORK}/ng.pid"]
        with open(f"{WORK}/receiver.out", "ab") as out:
            self.proc = subprocess.Popen(command, stdout=out, stderr=out)

        def listening():
            for port, proto, _ in LISTENERS:
                if proto == "udp":
                    continue
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                except OSError:
                    return False
            return True

        if not wait(listening, 30) or self.proc.poll() is not None:
            raise RuntimeError(f"{SERVER} does not listen: {open(f'{WORK}/receiver.out').read()[-2000:]}")
        time.sleep(1)  # the udp sockets open with the others

    def stop(self):
        kill(self.proc)
        self.proc = None


def outputs(listeners, ca, fmt, prefix=""):
    rows = []
    for name, (port, proto, framing) in listeners.items():
        row = {"name": prefix + name, "type": "syslog", "address": f"127.0.0.1:{port}", "protocol": proto, "format": fmt}
        if framing:
            row["framing"] = framing
        if proto == "tls":
            row["ca_file"] = ca
        rows.append(row)
    return rows


def one_line(text):
    return "".join(" " if ord(c) < 32 or 127 <= ord(c) <= 159 or c in "\u2028\u2029" else c for c in text)


def parse_cef(message):
    """Return (header fields, extension as a dict), following the CEF escapes."""
    parts, i, current = [], 0, ""
    while i < len(message) and len(parts) < 7:
        if message[i] == "\\" and i + 1 < len(message):
            current, i = current + message[i + 1], i + 2
            continue
        if message[i] == "|":
            parts.append(current)
            current = ""
        else:
            current += message[i]
        i += 1
    rest = message[i:]
    marks = []  # positions of "=" that no backslash escapes
    j = 0
    while j < len(rest):
        if rest[j] == "\\":
            j += 2
            continue
        if rest[j] == "=":
            marks.append((rest.rfind(" ", 0, j) + 1, j))
        j += 1
    fields = {}
    for n, (start, equals) in enumerate(marks):
        key = rest[start:equals]
        end = marks[n + 1][0] - 1 if n + 1 < len(marks) else len(rest)
        if key in fields:
            raise ValueError(f"field {key} twice")
        fields[key] = re.sub(r"\\(.)", lambda m: "\n" if m[1] == "n" else m[1], rest[equals + 1:end])
    return parts, fields


# Numbers of MITRE ATT&CK and ATLAS, which 1-SEC itself adds.
TECHNIQUES = re.compile(r"(?:AML\.)?T\d{4}(?:\.\d{3})?(?:[ ,;]+(?:AML\.)?T\d{4}(?:\.\d{3})?)*")


def read_record(line, fmt):
    """Return (id, problems of this record against nothing but its own form, fields)."""
    match = HEADER.match(line)
    if not match:
        raise ValueError(f"not a record of its own: {line[:120]!r}")
    pri, message = int(match[1]), match[6]
    if fmt == "json":
        data = json.loads(message)
        return data["id"], pri, data
    if fmt == "cef":
        head, fields = parse_cef(message)
        if len(head) != 7 or head[0] != "CEF:0" or head[1] != "1-SEC":
            raise ValueError(f"bad CEF header: {message[:160]!r}")
        unknown = set(fields) - {"rt", "externalId", "cat", "dvchost", "src", "suser", "msg", "cs1Label", "cs1"}
        if fields.get("cs1Label", "techniques") != "techniques" or ("cs1" in fields) != ("cs1Label" in fields):
            raise ValueError(f"forged field cs1: {fields.get('cs1Label')!r}")
        techniques = fields.get("cs1", "")
        title, description = head[5], fields.get("msg", "")
    else:
        head = message.split("|", 6)
        if len(head) != 7 or head[0] != "LEEF:2.0" or head[5] != "x09":
            raise ValueError(f"bad LEEF header: {message[:160]!r}")
        fields = {}
        for part in head[6].split("\t"):
            key, _, value = part.partition("=")
            if key in fields:
                raise ValueError(f"field {key} twice")
            fields[key] = value
        unknown = set(fields) - {"devTime", "devTimeFormat", "sev", "cat", "externalId", "identHostName", "src", "usrName", "title", "msg", "techniques"}
        techniques = fields.get("techniques", "")
        title, description = fields.get("title", ""), fields.get("msg", "")
    if unknown:
        raise ValueError(f"forged fields {sorted(unknown)}")
    if techniques and not TECHNIQUES.fullmatch(techniques):
        raise ValueError(f"forged techniques {techniques[:80]!r}")
    return fields["externalId"], pri, {"title": title, "description": description}


def expected(alert, fmt):
    title, description = alert["title"], alert["description"]
    if fmt == "json":
        return title, description
    if fmt == "cef":
        kept = description.replace("\r\n", "\n").replace("\r", "\n")
        return one_line(title), "\n".join(one_line(part) for part in kept.split("\n"))
    return one_line(title), one_line(description)


def judge(row, port, fmt, alerts):
    """Exactly one record for every alert the engine raised, and nothing else."""
    by_id = {a["id"]: a for a in alerts}
    lines = wait(lambda: read_lines(log_of(port)) if len(read_lines(log_of(port))) >= len(by_id) else None, 30) or read_lines(log_of(port))
    seen, problems = [], []
    for line in lines:
        try:
            ident, pri, got = read_record(line, fmt)
            alert = by_id[ident]
            seen.append(ident)
            title, description = expected(alert, fmt)
            if got["title"] != title or got["description"] != description:
                problems.append(f"text of {alert['title'][:30]!r} differs: {got['title']!r} / {got['description'][:200]!r}")
            if pri != PRI[alert["severity"]]:
                problems.append(f"priority {pri} for {alert['severity']}")
        except (ValueError, KeyError) as error:
            problems.append(f"{type(error).__name__}: {str(error)[:200]}")
    missing = len(set(by_id) - set(seen))
    repeated = len(seen) - len(set(seen))
    check(row, by_id and not problems and not missing and not repeated and len(lines) == len(by_id),
          f"{len(by_id)} alerts raised, {len(lines)} lines received, {missing} missing, {repeated} repeated; {problems[:3]}")


def formats(ca, other_ca):
    for fmt in FORMATS:
        listeners = {name: MATRIX[fmt, name] for name, _, _ in TRANSPORTS}
        wanted = outputs(listeners, ca, fmt)
        if fmt == "json":
            wrong = outputs(WRONG, ca, fmt)
            wrong[0]["ca_file"] = other_ca
            wrong[1]["address"] = f"127.0.0.2:{WRONG['wrong-name'][0]}"  # not in the certificate
            wanted += wrong
        folder = f"{WORK}/engine-{fmt}"
        os.makedirs(folder)
        with Source(folder, wanted) as engine:
            for level in ("low", "medium", "high", "critical"):
                engine.raise_alerts(2, level)
            engine.raise_alerts(1, "high", hostile=True)
            alerts = engine.alerts()
            titles = "".join(a["title"] for a in alerts)
            texts = "".join(a["description"] for a in alerts)
            check(f"{ROW}-{fmt}-hostile-input", "|" in titles and "\u2028" not in titles and "\n" in texts and "\t" in texts,
                  f"the engine's own alerts hold a pipe and no U+2028 in a title ({'|' in titles}, {chr(0x2028) not in titles}), "
                  f"line feed and tab in a description ({chr(10) in texts}, {chr(9) in texts})")
            for name, (port, _, _) in listeners.items():
                judge(f"{ROW}-{fmt}-{name}", port, fmt, alerts)
            if fmt == "json":
                stats = engine.outputs()
                for name, (port, _, _) in WRONG.items():
                    s, got = stats[name], read_lines(log_of(port))
                    check(f"{ROW}-{name}", not got and s["sent"] == 0 and s["waiting"] + s["failed"] > 0 and "certificate" in s["last_error"],
                          f"{len(got)} records received, sent {s['sent']}, waiting {s['waiting']}, error {s['last_error'][:160]!r}")


def missing_in(port, ids):
    got = []
    for line in read_lines(log_of(port)):
        try:
            got.append(read_record(line, "json")[0])
        except (ValueError, KeyError):
            got.append("unreadable")
    return len(ids - set(got)), len(got) - len(set(got)), got.count("unreadable")


def arrives(engine, row, receiver, what):
    ids = {a["id"] for a in engine.alerts()}
    started = time.monotonic()
    receiver.start()
    wait(lambda: all(not missing_in(port, ids)[0] for port, _, _ in KEPT.values()), 240, 2)
    took = time.monotonic() - started
    for name, (port, _, _) in KEPT.items():
        lost, repeated, unreadable = missing_in(port, ids)
        s = engine.outputs()[name]
        check(f"{row}-{name}", not lost and not unreadable and not s["failed"] and not s["dropped"],
              f"{what}: {len(ids)} alerts, {lost} missing, {repeated} repeated, {unreadable} unreadable, "
              f"failed {s['failed']}, dropped {s['dropped']}, after {took:.0f}s")


def outages(ca, receiver):
    folder = f"{WORK}/engine-kept"
    os.makedirs(folder)
    engine = Source(folder, outputs(KEPT, ca, "json"))
    with engine:
        first = {a["id"] for a in engine.raise_alerts(3)}
        ok = wait(lambda: all(not missing_in(port, first)[0] for port, _, _ in KEPT.values()), 40)
        check(f"{ROW}-connected", ok, "3 alerts reached the receiver on every TCP and TLS output before it was stopped")
        receiver.stop()
        time.sleep(2)
        engine.raise_alerts(5, "critical")
        time.sleep(5)
        arrives(engine, f"{ROW}-receiver-restart", receiver, "receiver stopped, 5 alerts raised, started again")

        receiver.stop()
        time.sleep(2)
        engine.raise_alerts(5, "medium")
        time.sleep(3)
        before = {a["id"] for a in engine.alerts()}
        engine.stop()
        engine.start()
        after = {a["id"] for a in engine.alerts()}
        check(f"{ROW}-restart-state", before <= after, f"{len(before)} alerts before the engine restart, {len(before & after)} listed after it")
        time.sleep(3)
        arrives(engine, f"{ROW}-engine-restart", receiver, "receiver down across an engine restart")


def main():
    os.makedirs(WORK, exist_ok=True)
    ca, cert, key = make_ca(WORK)
    other_ca, _, _ = make_ca(WORK, tag="other-")
    version = subprocess.run(["rsyslogd" if SERVER == "rsyslog" else "syslog-ng", "-v" if SERVER == "rsyslog" else "-V"],
                             capture_output=True, text=True).stdout.splitlines()[0]
    print("receiver: " + version, flush=True)
    receiver = Receiver(ca, cert, key)
    try:
        receiver.start()
        formats(ca, other_ca)
        outages(ca, receiver)
    finally:
        receiver.stop()
        with open(f"{WORK}/receiver.out", errors="replace") as f:
            print("--- receiver ---\n" + f.read()[-3000:], flush=True)


run_row(ROW, main)
