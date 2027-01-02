"""The built-in Keycloak reader and the actions at Keycloak, against a real Keycloak.

No adapter: the engine reads the realm itself, with a client that may only look. A second client
may change users. Two engine runs share one folder, the first one with dry_run.

Three people also travel. The country list is a file of two lines, and the first
sign-ins are moved 20 days back in the saved file, because nobody can wait here.

Needs: docker, ONESEC_BIN.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import tempfile
import time
from datetime import datetime, timedelta

from lib import BIN, Engine, check, run_row, sh, wait
from m09_identity import BASE, Keycloak, password

ROW, REALM = "KEYCLOAK-reader", "built-in"
PATH = f"/admin/realms/{REALM}"
OFFICE = "10.20.0.21"
STRANGERS = {"ana": "203.0.113.61", "ben": "203.0.113.62", "cho": "203.0.113.63", "boss": "203.0.113.64"}
ABROAD = {"eve": "198.18.1.9", "finn": "198.18.2.9", "gus": "198.18.3.9"}  # the list below calls this Japan
POLL = 150  # the engine asks once a minute


def code(secret):
    """The number that a phone shows now (RFC 6238)."""
    mac = hmac.new(secret.encode(), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


class Company:
    def __init__(self, kc):
        self.kc, self.secret, self.phone, self.ids = kc, password(), secrets.token_hex(10), {}
        kc.new_realm(REALM)
        # The set of kept events that the docs ask for, and a code may be used more than once in this test.
        # Keycloak takes the second setting only together with the type, so the whole policy is sent.
        kc.admin("PUT", PATH + "/events/config", dict(kc.admin("GET", PATH + "/events/config"), enabledEventTypes=[]))
        kc.admin("PUT", PATH, {
            "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyInitialCounter": 0, "otpPolicyDigits": 6,
            "otpPolicyLookAheadWindow": 1, "otpPolicyPeriod": 30, "otpPolicyCodeReusable": True})
        if kc.admin("GET", PATH).get("otpPolicyCodeReusable") is not True:
            raise RuntimeError("Keycloak did not take the policy for codes")
        self.reader = self.client("onesec-read", "view-events", "view-users", "view-clients", "view-realm")
        self.narrow = self.client("onesec-narrow", "view-events", "view-users")
        self.writer = self.client("onesec-write", "manage-users", "view-users")
        for name in ("ana", "ben", "cho", "boss"):
            self.ids[name] = self.person(name, True)
        for name in ("old.account", "dora", *ABROAD):
            self.ids[name] = self.person(name, False)

    def client(self, name, *roles):
        secret = password()
        made = self.kc.admin("POST", PATH + "/clients", {"clientId": name, "publicClient": False, "serviceAccountsEnabled": True,
                                                         "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "secret": secret})
        user = self.kc.admin("GET", f"{PATH}/clients/{made}/service-account-user")["id"]
        management = self.kc.admin("GET", PATH + "/clients?clientId=realm-management")[0]["id"]
        rights = [self.kc.admin("GET", f"{PATH}/clients/{management}/roles/{role}") for role in roles]
        self.kc.admin("POST", f"{PATH}/users/{user}/role-mappings/clients/{management}", rights)
        # Since 26.8.2 the Admin API takes only tokens with this scope, as docs/identity.md says.
        scope = next(s["id"] for s in self.kc.admin("GET", PATH + "/client-scopes") if s["name"] == "kc-admin-api")
        self.kc.admin("PUT", f"{PATH}/clients/{made}/default-client-scopes/{scope}")
        return name, secret

    def person(self, name, second_factor):
        record = self.kc.user_record(name, self.secret)
        if second_factor:
            record["credentials"].append({
                "type": "otp", "userLabel": "phone", "secretData": json.dumps({"value": self.phone}),
                "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})})
        return self.kc.admin("POST", PATH + "/users", record)

    def methods(self, name):
        return [c["type"] for c in self.kc.admin("GET", f"{PATH}/users/{self.ids[name]}/credentials")]

    def sign_in(self, name, ip, with_code=True, typed=None):
        form = {"grant_type": "password", "username": typed or name, "password": self.secret, "scope": "openid"}
        if with_code:
            form["totp"] = form["otp"] = code(self.phone)
        status, answer = self.kc.grant(REALM, ip, **form)
        if status != 200:
            raise RuntimeError(f"Keycloak refused {name}: {status} {answer}")
        return answer

    def usual(self, *names):
        for name in names:
            for _ in range(6):
                self.sign_in(name, OFFICE, with_code=name in STRANGERS)

    def take_over(self, name, typed=None):
        """An administrator removes the second factor, then somebody signs in from elsewhere."""
        for credential in self.kc.admin("GET", f"{PATH}/users/{self.ids[name]}/credentials"):
            if credential["type"] == "otp":
                self.kc.admin("DELETE", f"{PATH}/users/{self.ids[name]}/credentials/{credential['id']}")
        return self.sign_in(name, STRANGERS[name], with_code=False, typed=typed)

    def sessions(self, name):
        return len(self.kc.admin("GET", f"{PATH}/users/{self.ids[name]}/sessions"))


def alerts(engine, kind, name, user_id="no-id"):
    return [a for a in engine.alerts(kind=kind) if re.search(rf"\b({re.escape(name)}|{user_id})\b", a["description"])]


def expect(engine, label, kind, name, severities, user_id="no-id"):
    found = wait(lambda: [a for a in alerts(engine, kind, name, user_id) if a["severity"] in severities], POLL, 2)
    have = sorted({f"{a['severity']} {a['type']}" for a in engine.alerts()})
    check(ROW, found, f"{label}: want {'/'.join(severities)} {kind} about {name}; "
                      + (f"got {found[0]['severity']} {found[0]['description']}" if found else f"the engine has {have}"))
    return found


def records(engine, action, user_id):
    rows = engine.get("/api/v1/enforce/history?limit=1000").get("records") or []
    return [r for r in rows if r["action"] == action and user_id in r["target"]]


def approve(engine, action, user_id):
    """Approve the waiting action and return its final record."""
    def waiting():
        rows = engine.get("/api/v1/enforce/approvals/pending").get("pending") or []
        return [p for p in rows if p["action"] == action and user_id in p["target"]]
    found = wait(waiting, POLL, 2)
    if not found:
        raise RuntimeError(f"no {action} waits for an approval: {engine.get('/api/v1/enforce/history?limit=100')}")
    status, answer = engine.api("POST", "/api/v1/enforce/approve/" + found[0]["id"])
    if status != 200:
        raise RuntimeError(f"approval refused: {status} {answer}")
    done = wait(lambda: [r for r in records(engine, action, user_id) if r["status"] in ("SUCCESS", "FAILED", "DRY_RUN")], 60, 1)
    return done[0] if done else {"status": "no record"}


def remote_state(engine):
    return {r["kind"]: r["state"] for r in engine.get("/api/v1/status").get("remote_sources") or []}


def engine_for(folder, dry_run):
    data = os.path.join(folder, "data")
    os.makedirs(data, mode=0o700, exist_ok=True)
    engine = Engine(folder=folder, name="dry" if dry_run else "live", modules={
        "auth_fortress": {"sign_in_history": {"enabled": True, "state_file": os.path.join(data, "history.json"),
                                                "ip_country_file": os.path.join(folder, "countries.csv")}},
        "identity_monitor": {"account_lifecycle": {"enabled": True, "state_file": os.path.join(data, "accounts.json"), "dormant_days": 90}},
    }, extra={
        "enforcement": {
            "enabled": True, "dry_run": dry_run, "preset": "safe", "approval_gate": {"enabled": True},
            "identity_providers": [{"type": "keycloak", "address": f"{BASE}/realms/{REALM}", "protected_users": ["boss"], "max_people_per_hour": 1}],
            "policies": {"auth_fortress": {"enabled": True, "min_severity": "HIGH", "actions": [
                {"action": "end_sessions", "min_severity": "HIGH"}, {"action": "suspend_user", "min_severity": "HIGH"}]}}},
        "collectors": {"enabled": True, "state_dir": os.path.join(data, "collectors"),
                       "sources": [{"type": "keycloak", "log_path": f"{BASE}/realms/{REALM}", "tag": "keycloak"}]},
    })
    valid = engine.validate()
    if valid.returncode != 0:
        raise RuntimeError(f"settings refused: {valid.stdout}{valid.stderr}")
    return engine


def handled(engine):
    return next(m["activity"]["events_handled"] for m in engine.get("/api/v1/modules")["modules"] if m["name"] == "auth_fortress")


def first_run(kc, company, folder):
    engine = engine_for(folder, dry_run=True)
    with engine:
        check(ROW, wait(lambda: remote_state(engine).get("keycloak") == "current", 60, 1), f"the first poll is complete: {remote_state(engine)}")
        before, at_start = {a["id"] for a in engine.alerts()}, handled(engine)
        company.usual("ana", "ben", "cho", "boss", "old.account")
        # Keycloak takes any case and the mail address. One person stays one person.
        typed = ["ANA", "Ana@Corp.Example"]
        for name in typed:
            company.sign_in("ana", OFFICE, typed=name)
        logged = [e["details"].get("username") for e in kc.events(REALM, type="LOGIN", userId=company.ids["ana"])][-2:]
        check(ROW, len(logged) == 2, f"ana signed in as {typed}; Keycloak wrote {logged}, always with her user ID")
        read = wait(lambda: handled(engine) >= at_start + 32, POLL, 2)
        time.sleep(3)
        loud = [f"{a['severity']} {a['type']}: {a['description']}" for a in engine.alerts()
                if a["id"] not in before and a["severity"] in ("MEDIUM", "HIGH", "CRITICAL") and a["module"] in ("auth_fortress", "identity_monitor")]
        check(ROW, read and not loud, f"32 ordinary sign-ins: {handled(engine) - at_start} events read, want nothing of MEDIUM or worse, got {loud}")
        at_start = handled(engine)
        company.usual(*ABROAD)
        if not wait(lambda: handled(engine) >= at_start + 6 * len(ABROAD), POLL, 2):
            raise RuntimeError("the sign-ins of the travellers were not read")

        company.take_over("ana", typed="ANA@corp.example")
        kc.give_realm_admin(REALM, company.ids["dora"])
        expect(engine, "second factor removed, then a stranger", "mfa_removed", "ana", ("HIGH",))
        expect(engine, "a new realm administrator", "privilege_escalation", "dora", ("HIGH", "CRITICAL"), company.ids["dora"])
        planned = wait(lambda: records(engine, "end_sessions", company.ids["ana"]), 30, 1)
        check(ROW, planned and planned[0]["status"] == "DRY_RUN" and company.sessions("ana") > 0,
              f"dry run: record {planned[0]['status'] if planned else 'missing'}, Keycloak still has {company.sessions('ana')} sessions of ana")

        # The review of accounts reads the same realm.
        done = sh(BIN, "check", "--accounts", "--format", "json", "--config", engine.path, check_exit=False, env=engine.env(), cwd=folder)
        listed = {a["name"]: a for a in json.loads(done.stdout)["accounts"] if a["source"].startswith("keycloak")}
        facts = {n: (listed.get(n, {}).get("second_factor"), listed.get(n, {}).get("admin"), bool(listed.get(n, {}).get("last_used"))) for n in ("ana", "ben", "dora")}
        check(ROW, facts["ana"][0] is False and facts["ben"] == (True, False, True) and facts["dora"][1] is True,
              f"1sec check --accounts (second factor, administrator, last use known): {facts}")
        less = dict(engine.env(), KEYCLOAK_CLIENT_ID=company.narrow[0], KEYCLOAK_CLIENT_SECRET=company.narrow[1])
        done = sh(BIN, "check", "--accounts", "--format", "json", "--config", engine.path, check_exit=False, env=less, cwd=folder)
        unknown = {a["name"]: a.get("admin") for a in json.loads(done.stdout)["accounts"] if a["source"].startswith("keycloak")}
        check(ROW, "dora" in unknown and set(unknown.values()) <= {None, True} and "view-clients" in done.stdout + done.stderr,
              f"a client that may not see roles calls nobody an ordinary user: {unknown}")
        return {a["id"] for a in alerts(engine, "mfa_removed", "ana")}


def months_later(folder):
    """A test cannot wait for months, so the last use of one account is moved back in the saved file."""
    path = os.path.join(folder, "data", "accounts.json")
    with open(path) as f:
        state = json.load(f)
    moved = 0
    for account in state["accounts"]:
        if account.get("name") == "old.account":
            moved += 1
            for field in ("last_seen", "last_use"):
                if account.get(field):
                    at = re.sub(r"\.\d+", "", account[field]).replace("Z", "+00:00")
                    account[field] = (datetime.fromisoformat(at) - timedelta(days=200)).isoformat()
    with open(path, "w") as f:
        json.dump(state, f)
    history = os.path.join(folder, "data", "history.json")
    with open(history) as f:
        state = json.load(f)
    for person in state["people"].values():  # days since 1970; the last sign-in was yesterday
        person["first"] -= 20
        for item in (person.get("networks") or []) + (person.get("countries") or []):
            item["f"], item["l"] = item["f"] - 20, item["l"] - 1
    with open(history, "w") as f:
        json.dump(state, f)
    rights = os.stat(path).st_mode & 0o777
    check(ROW, moved == 1 and rights == 0o600, f"old.account is in the saved file once: {moved}; the file has rights {oct(rights)}")


def travel(kc, company, engine):
    """eve is at the office and abroad within a minute, finn was at the office yesterday,
    and somebody guesses the password of gus from abroad."""
    company.sign_in("eve", OFFICE, with_code=False)
    company.sign_in("eve", ABROAD["eve"], with_code=False)
    company.sign_in("finn", ABROAD["finn"], with_code=False)
    for _ in range(3):
        status, answer = kc.grant(REALM, ABROAD["gus"], grant_type="password", username="gus", password="not the password", scope="openid")
        if (answer.get("error"), answer.get("error_description")) != ("invalid_grant", "Invalid user credentials"):
            raise RuntimeError(f"Keycloak answers {status} {answer} to a wrong password")
    company.sign_in("gus", ABROAD["gus"], with_code=False)
    expect(engine, "abroad within a minute", "distant_login", "eve", ("MEDIUM",), company.ids["eve"])
    expect(engine, "abroad a day later", "new_sign_in_place", "finn", ("LOW",), company.ids["finn"])
    expect(engine, "abroad after three wrong passwords", "new_sign_in_place", "gus", ("MEDIUM",), company.ids["gus"])
    far = [n for n in ("finn", "gus") if alerts(engine, "distant_login", n, company.ids[n])]
    check(ROW, not far, f"nobody else travelled too fast: {far or 'nobody'}")
    shown = sh(BIN, "alerts", "people", "--json", "--config", engine.path, env=engine.env(), cwd=engine.folder, check_exit=False)
    order = [next((n for n in ABROAD if company.ids[n] in (p["id"], p.get("name")) or p.get("name") == n), None) for p in json.loads(shown.stdout)["people"]]
    order = [n for n in order if n]
    check(ROW, order[-1:] == ["finn"] and set(order) == set(ABROAD), f"1sec alerts people puts the one with the weakest sign last: {order}")


def second_run(kc, company, folder, told):
    engine = engine_for(folder, dry_run=False)
    with engine:
        travel(kc, company, engine)
        company.usual("old.account")
        expect(engine, "an account that nobody used for 200 days", "dormant_account_active", "old.account", ("MEDIUM",))
        check(ROW, not {a["id"] for a in alerts(engine, "mfa_removed", "ana")} - told, "after the restart, old events are not read a second time")

        # The usual networks of cho come from the file of the first run.
        token = company.take_over("cho")
        expect(engine, "second factor removed after a restart", "mfa_removed", "cho", ("HIGH",))
        had = company.sessions("cho")
        ended = approve(engine, "end_sessions", company.ids["cho"])
        renewed = kc.refresh(REALM, token["refresh_token"], STRANGERS["cho"])[0]
        check(ROW, ended["status"] == "SUCCESS" and had > 0 and company.sessions("cho") == 0 and renewed == 400,
              f"end_sessions: {ended['status']} {ended.get('error', '')}; sessions {had} then {company.sessions('cho')}; renewing the token answers {renewed}")
        before = kc.admin("GET", f"{PATH}/users/{company.ids['cho']}")
        stopped = approve(engine, "suspend_user", company.ids["cho"])
        after = kc.admin("GET", f"{PATH}/users/{company.ids['cho']}")
        changed = {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
        check(ROW, stopped["status"] == "SUCCESS" and after["enabled"] is False and changed == {"enabled"} and company.methods("cho") == ["password"],
              f"suspend_user: {stopped['status']} {stopped.get('error', '')}; changed fields: {sorted(changed)}")

        # A limit of one person an hour, and an account that nobody may touch.
        company.take_over("ben")
        company.take_over("boss")
        expect(engine, "the alert for ben", "mfa_removed", "ben", ("HIGH",))
        expect(engine, "the alert for a protected person", "mfa_removed", "boss", ("HIGH",))
        refused = approve(engine, "end_sessions", company.ids["ben"])
        check(ROW, refused["status"] == "FAILED" and company.sessions("ben") > 0, f"over the hourly limit: {refused['status']}, {refused.get('error')}")
        touched = [r for r in records(engine, "end_sessions", company.ids["boss"]) if r["status"] == "SUCCESS"]
        waits = [p for p in engine.get("/api/v1/enforce/approvals/pending").get("pending") or [] if company.ids["boss"] in p["target"]]
        check(ROW, not touched and not waits and company.sessions("boss") > 0, f"protected person: {len(touched)} actions, {len(waits)} waiting")

        kc.admin("PUT", PATH + "/events/config", dict(kc.admin("GET", PATH + "/events/config"), eventsEnabled=False))
        found = wait(lambda: [a for a in engine.alerts(kind="provider_warning") if "log" in a["title"].lower()], POLL, 2)
        check(ROW, found, f"the event log was turned off: {found[0]['severity'] + ' ' + found[0]['description'] if found else engine.alerts(kind='provider_warning')}")
        check(ROW, wait(lambda: remote_state(engine).get("keycloak") == "log_off", POLL, 2), f"the source says so too: {remote_state(engine)}")


def secret_free(folder, *values):
    """No password or client secret may be in any file that the engine wrote."""
    hits, files = [], 0
    for root, _, names in os.walk(folder):
        for name in names:
            path = os.path.join(root, name)
            with open(path, "rb") as f:
                data = f.read()
            files += 1
            if any(form in data for value in values for form in (value.encode(), base64.b64encode(value.encode()))):
                hits.append(os.path.relpath(path, folder))
    check(ROW, files > 3 and not hits, f"{files} files searched for passwords and secrets: {hits or 'none'}")


def main():
    kc = Keycloak()
    try:
        kc.start()
        company = Company(kc)
        ready = all(sorted(company.methods(n)) == ["otp", "password"] for n in STRANGERS)
        check(ROW, ready, "the test accounts have a password and a second factor in Keycloak")
        os.environ.update(zip(("KEYCLOAK_CLIENT_ID", "KEYCLOAK_CLIENT_SECRET"), company.reader))
        os.environ.update(zip(("KEYCLOAK_WRITE_CLIENT_ID", "KEYCLOAK_WRITE_CLIENT_SECRET"), company.writer))
        folder = tempfile.mkdtemp(prefix="onesec-")
        with open(os.path.join(folder, "countries.csv"), "w") as f:
            f.write("10.20.0.0,10.20.0.255,DE\n198.18.0.0,198.19.255.255,JP\n")
        told = first_run(kc, company, folder)
        months_later(folder)
        second_run(kc, company, folder, told)
        secret_free(folder, company.secret, company.reader[1], company.writer[1], company.narrow[1], company.phone)
    finally:
        kc.stop()


if __name__ == "__main__":
    run_row(ROW, main)
