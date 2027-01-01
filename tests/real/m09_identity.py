"""M09 and the identity half of M07: a real Keycloak, a small adapter, the real engine.

Keycloak runs in dev mode on 127.0.0.1 (official image, pinned by digest). Everything is done
through its admin API, token endpoint and login pages. The adapter reads Keycloak's events API
and posts documented 1-SEC events, as an operator would write it from docs/connect-your-systems.md
and /api/v1/event-schemas. What should happen is decided from what Keycloak itself recorded.

Keycloak trusts X-Forwarded-For here (--proxy-headers), as it does behind a reverse proxy, so the
test can act from office addresses and from internet addresses. Passwords are made at run time.

Needs: docker, ONESEC_BIN.
"""
import base64
import collections
import hashlib
import html
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

from lib import Engine, check, run_row, sh, wait

IMAGE = "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
BASE = "http://127.0.0.1:8080"
REDIRECT = "http://127.0.0.1:9/callback"  # nothing listens; the code is read from the redirect

# Private addresses are the office; the documentation ranges count as the internet.
ADMIN_DESK, DESK, HOME = "10.20.0.5", "10.20.0.21", "198.51.100.50"
GUESSER, SPRAYER, THIEF, IMPORTER = "203.0.113.10", "203.0.113.20", "203.0.113.66", "198.51.100.99"

# The event types each module says it takes (EventTypes in its source), of those sent here.
TAKES = {
    "identity_monitor": {"user_created", "user_updated", "email_changed", "password_changed", "password_reset",
                         "role_change", "service_account_activity", "auth_success", "session_activity"},
    "auth_fortress": {"user_updated", "password_changed", "password_reset", "auth_success", "auth_failure",
                      "session_activity", "logout"},
}
BAD = ("MEDIUM", "HIGH", "CRITICAL")
# Listed by name, because Keycloak does not keep token renewals (REFRESH_TOKEN) otherwise.
KEPT = [kind + end for kind in ("LOGIN", "REFRESH_TOKEN", "CODE_TO_TOKEN", "LOGOUT", "CLIENT_LOGIN", "UPDATE_PASSWORD",
                                "UPDATE_CREDENTIAL", "UPDATE_EMAIL", "UPDATE_PROFILE") for end in ("", "_ERROR")]


def password():
    return "P-" + secrets.token_urlsafe(18)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Keycloak:
    def __init__(self):
        self.admin_password, self.token, self.taken = password(), "", 0.0
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))
        self.client_secrets = {}

    def http(self, method, url, data=None, form=None, ip=None, token=None, headers=None):
        """Return (status, headers, body bytes)."""
        headers = dict(headers or {})
        if form is not None:
            data, headers["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        elif data is not None:
            data, headers["Content-Type"] = json.dumps(data).encode(), "application/json"
        if ip:
            headers["X-Forwarded-For"] = ip
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(url if url.startswith("http") else BASE + url, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=60) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()

    def start(self):
        os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"] = self.admin_password  # by name, so it is in no command line
        sh("docker", "run", "-d", "--name", "keycloak", "-p", "127.0.0.1:8080:8080", "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap",
           "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD", IMAGE, "start-dev", "--proxy-headers=xforwarded")

        def up():
            try:
                return self.http("GET", "/realms/master")[0] == 200
            except OSError:
                return False

        if not wait(up, 180, 2):
            raise RuntimeError("Keycloak did not start: " + sh("docker", "logs", "--tail", "40", "keycloak").stdout)
        self.admin("PUT", "/admin/realms/master", {"sslRequired": "none"}, ip=None)
        print("Keycloak", self.admin("GET", "/admin/serverinfo")["systemInfo"]["version"], IMAGE.split("@")[1], flush=True)

    def stop(self):
        sh("docker", "rm", "-f", "keycloak", check_exit=False)

    def grant(self, realm, ip=None, **form):
        """One call of the token endpoint. Return (status, answer)."""
        client = form.setdefault("client_id", "portal")
        if client in self.client_secrets.get(realm, {}):
            form["client_secret"] = self.client_secrets[realm][client]
        status, _, body = self.http("POST", f"/realms/{realm}/protocol/openid-connect/token", form=form, ip=ip)
        return status, json.loads(body)

    def login(self, realm, username, secret, ip, client="portal"):
        return self.grant(realm, ip, client_id=client, grant_type="password", username=username, password=secret, scope="openid")

    def tokens(self, realm, username, secret, ip, client="portal"):
        status, answer = self.login(realm, username, secret, ip, client)
        if status != 200:
            raise RuntimeError(f"Keycloak refused {username}: {status} {answer.get('error_description')}")
        return answer

    def refresh(self, realm, token, ip):
        return self.grant(realm, ip, grant_type="refresh_token", refresh_token=token)

    def admin(self, method, path, data=None, ip=ADMIN_DESK, token=None):
        """The admin REST API, by the bootstrap administrator unless a user token is given."""
        if not token:
            if time.monotonic() - self.taken > 20:  # master tokens live one minute
                _, _, body = self.http("POST", "/realms/master/protocol/openid-connect/token", form={
                    "grant_type": "password", "client_id": "admin-cli", "username": "bootstrap", "password": self.admin_password})
                self.token, self.taken = json.loads(body)["access_token"], time.monotonic()
            token = self.token
        status, headers, body = self.http(method, path, data=data, ip=ip, token=token)
        if status >= 300:
            raise RuntimeError(f"{method} {path} answered {status}: {body[:300]}")
        if status == 201 and headers.get("Location"):
            return headers["Location"].rsplit("/", 1)[1]
        return json.loads(body) if body else None

    def events(self, realm, kind="events", **wanted):
        """What Keycloak recorded, oldest first. kind is events or admin-events."""
        rows = self.admin("GET", f"/admin/realms/{realm}/{kind}?max=2000")
        return sorted((e for e in rows if all(e.get(k) == v for k, v in wanted.items())), key=lambda e: e["time"])

    def admin_events(self, realm, **wanted):
        return self.events(realm, "admin-events", **wanted)

    def new_realm(self, realm):
        self.admin("POST", "/admin/realms", {"realm": realm, "enabled": True, "sslRequired": "none", "accessTokenLifespan": 900,
                                             "eventsEnabled": True, "adminEventsEnabled": True, "adminEventsDetailsEnabled": True,
                                             "enabledEventTypes": KEPT})
        stored = self.admin("GET", f"/admin/realms/{realm}/events/config")
        if not (stored["eventsEnabled"] and stored["adminEventsEnabled"] and stored["adminEventsDetailsEnabled"]):
            raise RuntimeError(f"event storage is not on: {stored}")
        base = f"/admin/realms/{realm}"
        # Without this, the service account user must fill in a profile form at its first sign-in.
        action = self.admin("GET", base + "/authentication/required-actions/VERIFY_PROFILE")
        self.admin("PUT", base + "/authentication/required-actions/VERIFY_PROFILE", dict(action, enabled=False))
        self.client_secrets[realm] = {"backup": password()}
        self.admin("POST", base + "/clients", {"clientId": "portal", "publicClient": True, "directAccessGrantsEnabled": True,
                                               "standardFlowEnabled": True, "redirectUris": [REDIRECT]})
        self.admin("POST", base + "/clients", {"clientId": "backup", "publicClient": False, "serviceAccountsEnabled": True,
                                               "standardFlowEnabled": False, "secret": self.client_secrets[realm]["backup"]})
        for role in ("admin", "staff"):
            self.admin("POST", base + "/roles", {"name": role})

    @staticmethod
    def user_record(username, secret, temporary=False):
        return {"username": username, "email": f"{username}@corp.example", "firstName": "Test", "lastName": "Person", "enabled": True,
                "emailVerified": True, "credentials": [{"type": "password", "value": secret, "temporary": temporary}]}

    def new_user(self, realm, username, secret, ip=ADMIN_DESK, temporary=False):
        return self.admin("POST", f"/admin/realms/{realm}/users", self.user_record(username, secret, temporary), ip=ip)

    def change_user(self, realm, user_id, ip=ADMIN_DESK, **changes):
        """Read, change and write back the whole user, as the admin console does."""
        record = self.admin("GET", f"/admin/realms/{realm}/users/{user_id}")
        self.admin("PUT", f"/admin/realms/{realm}/users/{user_id}", dict(record, **changes), ip=ip)

    def give_role(self, realm, user_id, role, ip=ADMIN_DESK, token=None):
        record = self.admin("GET", f"/admin/realms/{realm}/roles/{role}", token=token)
        self.admin("POST", f"/admin/realms/{realm}/users/{user_id}/role-mappings/realm", [record], ip=ip, token=token)

    def give_realm_admin(self, realm, user_id):
        """Keycloak's own administrator role of a realm: realm-management / realm-admin."""
        client = self.admin("GET", f"/admin/realms/{realm}/clients?clientId=realm-management")[0]["id"]
        role = self.admin("GET", f"/admin/realms/{realm}/clients/{client}/roles/realm-admin")
        self.admin("POST", f"/admin/realms/{realm}/users/{user_id}/role-mappings/clients/{client}", [role])

    def browser(self, realm, username, secret, ip, new_password=None, action=None, wrong=None, profile=None):
        """Sign in through Keycloak's own pages, as a browser does. Return the tokens."""
        cookies = {}

        def go(method, url, form=None):
            status, headers, body = self.http(method, url, form=form, ip=ip,
                                              headers={"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())})
            for cookie in headers.get_all("Set-Cookie") or []:
                name, _, value = cookie.split(";")[0].partition("=")
                cookies[name] = value
            return status, headers, body.decode(errors="replace")

        query = {"client_id": "portal", "response_type": "code", "scope": "openid", "redirect_uri": REDIRECT}
        if action:
            query["kc_action"] = action
        url = f"{BASE}/realms/{realm}/protocol/openid-connect/auth?{urllib.parse.urlencode(query)}"
        attempts = [wrong, secret] if wrong else [secret]
        status, headers, page = go("GET", url)
        for _ in range(10):
            if status in (302, 303):
                url = urllib.parse.urljoin(url, headers["Location"])
                if url.startswith(REDIRECT):
                    break
                status, headers, page = go("GET", url)
                continue
            form_action = re.search(r'<form[^>]*\baction="([^"]+)"', page)
            if status != 200 or not form_action:
                text = " ".join(re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<(script|style).*?</\1>", " ", page)).split())
                raise RuntimeError(f"Keycloak page for {username}: HTTP {status} {text[:300]}")
            if 'name="password-new"' in page and new_password:
                form = {"password-new": new_password, "password-confirm": new_password}
            elif 'name="password"' in page and attempts:
                form = {"username": username, "password": attempts.pop(0), "credentialId": ""}
            elif 'name="email"' in page and profile:
                form = profile
            else:
                raise RuntimeError(f"Keycloak asked {username} for something unexpected: {re.findall(r'name=.([a-zA-Z._-]+)', page)[:20]}")
            url = urllib.parse.urljoin(url, html.unescape(form_action[1]))
            status, headers, page = go("POST", url, form)
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("code")
        if not url.startswith(REDIRECT) or not code:
            raise RuntimeError(f"Keycloak did not sign {username} in")
        status, answer = self.grant(realm, ip, grant_type="authorization_code", code=code[0], redirect_uri=REDIRECT)
        if status != 200:
            raise RuntimeError(f"code exchange for {username}: {status}")
        return answer


def unpad(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def accepted_by_app(kc, realm, access_token):
    """What an application does that checks tokens itself: Keycloak's public key and the expiry time."""
    head, body, signature = access_token.split(".")
    header = json.loads(unpad(head))
    keys = json.loads(kc.http("GET", f"/realms/{realm}/protocol/openid-connect/certs")[2])["keys"]
    key = next(k for k in keys if k["kid"] == header["kid"])
    n, e = int.from_bytes(unpad(key["n"]), "big"), int.from_bytes(unpad(key["e"]), "big")
    size = (n.bit_length() + 7) // 8
    info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(f"{head}.{body}".encode()).digest()
    good = pow(int.from_bytes(unpad(signature), "big"), e, n).to_bytes(size, "big") == b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
    claims = json.loads(unpad(body))
    if header["alg"] != "RS256" or not good or claims["exp"] <= time.time():
        raise RuntimeError("the application would refuse this token")
    return claims


def stamp(millis=None):
    at = datetime.now(timezone.utc) if millis is None else datetime.fromtimestamp(millis / 1000, timezone.utc)
    return at.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event(number, kind, at, ip, details, source="keycloak-adapter", summary=""):
    """number is stable for one observation. The engine names it in alerts only when it is a UUID."""
    return {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, number)), "timestamp": at, "source": source, "module": "external", "type": kind, "severity": "INFO",
            "summary": summary or kind, "source_ip": ip or "", "details": {k: v for k, v in details.items() if v}}


class Adapter:
    """Keycloak's events of one realm as 1-SEC events. Every value comes from Keycloak."""

    def __init__(self, kc, realm):
        self.kc, self.realm, self.engine = kc, realm, None
        self.seen, self.known, self.looked_up, self.clients = set(), {}, {}, {}
        self.realm_names = {r["id"]: r["realm"] for r in kc.admin("GET", "/admin/realms")}
        self.sent = []
        self.ignored = collections.Counter()
        self.detail_keys = collections.defaultdict(set)

    def user(self, user_id):
        """The user as Keycloak knows it now, or as the events last showed it."""
        if user_id and user_id not in self.looked_up:
            try:
                self.looked_up[user_id] = self.kc.admin("GET", f"/admin/realms/{self.realm}/users/{user_id}")
            except RuntimeError:
                return self.known.get(user_id, {})
        return self.looked_up.get(user_id, {})

    def name(self, user_id):
        return (self.known.get(user_id) or self.user(user_id)).get("username")

    def client_name(self, realm_id, client):
        realm = self.realm_names.get(realm_id, realm_id)
        if (realm, client) not in self.clients:
            self.clients[realm, client] = self.kc.admin("GET", f"/admin/realms/{realm}/clients/{client}")["clientId"]
        return self.clients[realm, client]

    def login_event(self, e):
        """Return [(type, details)] for one login event."""
        kind, d, user_id = e["type"], e.get("details") or {}, e.get("userId")
        self.detail_keys[kind].update(d)
        name = d.get("username") or self.name(user_id)
        who = {"username": name, "user_id": user_id, "session_id": e.get("sessionId"), "event_time": stamp(e["time"])}
        if kind == "LOGIN":
            browser = d.get("response_type") == "code"  # a person at Keycloak's login page
            service = bool(self.user(user_id).get("serviceAccountClientId"))
            out = [("auth_success", dict(who, auth_method=d.get("grant_type") or d.get("auth_method"),
                                         interactive="true" if browser else None, account_type="service_account" if service else None))]
            if service:
                out.append(("service_account_activity", {"account_id": user_id, "resource": e.get("clientId"),
                                                         "action": "interactive login" if browser else f"LOGIN {d.get('grant_type')}"}))
            return out
        if kind == "LOGIN_ERROR" and name:
            return [("auth_failure", dict(who, reason=e.get("error"), method=d.get("grant_type")))]
        if kind == "CLIENT_LOGIN":
            return [("service_account_activity", {"account_id": user_id, "action": kind, "resource": e.get("clientId")})]
        if kind == "REFRESH_TOKEN":
            return [("session_activity", who)]
        if kind == "LOGOUT":
            return [("logout", who)]
        if kind == "UPDATE_PASSWORD":  # the person did it: actor and account are the same ID
            return [("password_changed", dict(who, initiated_by=user_id, actor=user_id))]
        if kind in ("UPDATE_EMAIL", "UPDATE_PROFILE") and d.get("updated_email") and d.get("updated_email") != d.get("previous_email"):
            if ("email", user_id, d["updated_email"]) in self.seen:
                return []  # Keycloak may record one change under both types
            self.seen.add(("email", user_id, d["updated_email"]))
            return [("email_changed", dict(who, old_email=d.get("previous_email"), new_email=d["updated_email"],
                                           email=d["updated_email"], initiated_by=user_id, actor=user_id))]
        self.ignored[kind] += 1
        return []

    def admin_event(self, e):
        op, kind, auth = e["operationType"], e["resourceType"], e["authDetails"]
        parts, rep = e.get("resourcePath", "").split("/"), json.loads(e.get("representation") or "null")
        actor, at = auth["userId"], stamp(e["time"])
        by = self.client_name(auth["realmId"], auth["clientId"])
        user_id = parts[1] if len(parts) > 1 and parts[0] == "users" else None
        # A partial import records each user with resource type REALM, at users/{id}.
        if kind in ("USER", "REALM") and user_id and len(parts) == 2:
            old = self.known.get(user_id, {})
            new = dict(old, **(rep or {}))
            self.known[user_id] = new
            self.looked_up.pop(user_id, None)
            who = {"user_id": user_id, "username": new.get("username"), "event_time": at}
            if op == "CREATE":
                full = " ".join(filter(None, (new.get("firstName"), new.get("lastName"))))
                return [("user_created", dict(who, email=new.get("email"), name=full, created_by=actor, source="keycloak"))]
            if op == "DELETE":
                return [("user_updated", dict(who, mutation_type="deleted", actor=actor))]
            out = []
            if "enabled" in old and new.get("enabled") != old["enabled"]:
                out.append(("user_updated", dict(who, mutation_type="enabled" if new["enabled"] else "disabled", actor=actor)))
            if old.get("email") and new.get("email") != old["email"]:
                out.append(("email_changed", dict(who, old_email=old["email"], new_email=new.get("email"), email=new.get("email"),
                                                  initiated_by=actor, actor=actor, method=by)))
            return out
        if kind == "USER" and op == "ACTION" and user_id:
            who = {"user_id": user_id, "username": self.name(user_id), "event_time": at}
            if parts[2:] == ["reset-password"]:
                return [("password_reset", dict(who, initiated_by=actor, actor=actor, method=by))]
            if parts[2:] == ["logout"]:
                return [("logout", dict(who, session_scope="all"))]
        if op == "CREATE" and kind in ("REALM_ROLE_MAPPING", "CLIENT_ROLE_MAPPING") and user_id:
            return [("role_change", {"user_id": user_id, "new_role": role["name"], "granted_by": actor}) for role in rep]
        self.ignored[f"admin {op} {kind} {parts[0]}"] += 1
        return []

    def read(self):
        """New events of both kinds in Keycloak's time order, translated."""
        rows = [(e["time"], n, e) for n, kind in enumerate(("admin-events", "events")) for e in self.kc.events(self.realm, kind)]
        out = []
        for _, admin, e in sorted(rows, key=lambda r: r[:2]):
            key = e.get("id") or hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()[:32]
            if key in self.seen:
                continue
            self.seen.add(key)
            translated = self.admin_event(e) if "operationType" in e else self.login_event(e)
            ip = e["authDetails"].get("ipAddress") if "operationType" in e else e.get("ipAddress")
            what = f"Keycloak {e.get('operationType') or e.get('type')} {e.get('resourceType', '')}".strip()
            out += [event(f"keycloak:{self.realm}:{key}:{n}", kind, stamp(e["time"]), ip, details, summary=what) for n, (kind, details) in enumerate(translated)]
        return out


def activity(engine):
    return {m["name"]: m["activity"] for m in engine.get("/api/v1/modules")["modules"] if m["name"] in TAKES}


def post(engine, events):
    """Post the events and wait until both modules have handled all of them."""
    before = activity(engine)
    for e in events:
        engine.send(e)
        SENT[e["id"]] = e
    need = {name: before[name]["events_handled"] + sum(e["type"] in types for e in events) for name, types in TAKES.items()}

    def handled():
        now = activity(engine)
        return all(now[n]["events_handled"] >= need[n] and not now[n]["in_flight"] for n in need)

    if not wait(handled, 30):
        raise RuntimeError(f"the modules did not handle {len(events)} events: {activity(engine)}, needed {need}")
    if any(activity(engine)[n]["events_failed"] > before[n]["events_failed"] for n in need):
        raise RuntimeError("a module failed to handle an event")
    return events


def ship(adapter, engine):
    events = post(engine, adapter.read())
    adapter.sent += events
    return events


def pick(events, kind=None, **details):
    """The IDs of the sent events of this type with these details."""
    return {e["id"] for e in events if (kind is None or e["type"] == kind)
            and all(e["details"].get(k, e.get(k)) == v for k, v in details.items())}


def raised(engine, ids, module=None):
    return [a for a in engine.alerts(module)
            if ids & set(a.get("event_ids") or []) or (a.get("metadata") or {}).get("parent_event_id") in ids]


SENT = {}  # every posted event by ID, to show what a failed check had sent


def shown(ids):
    events = [SENT[i] for i in sorted(ids, key=lambda i: SENT[i]["timestamp"])]
    return json.dumps([{k: e[k] for k in ("type", "source_ip", "details")} for e in events[:2]], sort_keys=True)


def seen(alerts):
    return sorted({f"{a['module']}/{a['type']} {a['severity']}" for a in alerts}) or "no alert"


DONE = set()


def expect(label, row, ok, text):
    DONE.add(label)
    check(row, ok, f"{label}: {text}")


def alerted(label, row, engine, ids, module, kind, severities, fact, fact_ok):
    """Keycloak's records must show the action (fact), and then the engine must have raised the alert."""
    found = [a for a in raised(engine, ids, module) if a["type"] == kind]
    ok = bool(fact_ok and ids and any(a["severity"] in severities for a in found))
    expect(label, row, ok, f"Keycloak: {fact}{'' if fact_ok else ' (NOT what the test did)'}; {len(ids)} event(s) sent; "
                           f"want {module}/{kind} {'/'.join(severities)}; got {seen(raised(engine, ids))}, {len(found)} of this kind"
                           + ("" if ok else f"; sent {shown(ids)}"))


def quiet(label, row, engine, ids, fact, fact_ok):
    found = [a for a in raised(engine, ids) if a["severity"] in BAD]
    expect(label, row, fact_ok and ids and not found,
           f"Keycloak: {fact}{'' if fact_ok else ' (NOT what the test did)'}; {len(ids)} event(s) sent; "
           f"want nothing of MEDIUM or worse; got {seen(raised(engine, ids))}")


def engine_for(name):
    engine = Engine(name=name, modules={"auth_fortress": {"session_state": {"enabled": True}}})
    state = os.path.join(engine.folder, "account-lifecycle.json")
    engine.config["modules"]["identity_monitor"] = {"enabled": True, "settings": {"account_lifecycle": {"enabled": True, "state_file": state}}}
    valid = engine.validate()
    if valid.returncode != 0:
        raise RuntimeError(f"settings refused: {valid.stdout}{valid.stderr}")
    return engine


class Scenarios:
    def __init__(self, kc, engine):
        self.kc, self.engine = kc, engine
        kc.new_realm("corp")
        self.adapter = Adapter(kc, "corp")
        self.secret = password()

    def ship(self):
        return ship(self.adapter, self.engine)

    def user(self, username, ip=ADMIN_DESK):
        return self.kc.new_user("corp", username, self.secret, ip)

    def use_token(self, tokens, ip):
        """The application accepts the token and reports the use, with the values in the token."""
        claims = accepted_by_app(self.kc, "corp", tokens["access_token"])
        use = event(f"orders-app:{secrets.token_hex(12)}", "session_activity", stamp(), ip,
                    {"session_id": claims["sid"], "user_id": claims["sub"], "username": claims["preferred_username"], "event_time": stamp()},
                    source="orders-app", summary="request with a Keycloak access token")
        post(self.engine, [use])
        return {use["id"]}

    def creation(self):
        for name in ("clerk.one", "clerk.two", "clerk.three"):
            self.user(name)
        events = self.ship()
        said = self.kc.admin_events("corp", operationType="CREATE", resourceType="USER")
        ids = pick(events, "user_created")
        quiet("users made one by one", "M09", self.engine, ids, f"{len(said)} users created", len(said) == 3 and len(ids) == 3)

        for label, ip, names, severities in (
                ("bulk creation at the office", ADMIN_DESK, [f"office.{a}{b}" for a in "ab" for b in "abcdefg"], ("LOW", *BAD)),
                ("bulk creation from the internet", IMPORTER, [f"staff.{a}{b}" for a in "abc" for b in "abcdefghijklmnopqrst"], ("HIGH", "CRITICAL"))):
            self.kc.admin("POST", "/admin/realms/corp/partialImport",
                          {"ifResourceExists": "FAIL", "users": [self.kc.user_record(n, self.secret) for n in names]}, ip=ip)
            events = self.ship()
            said = [e for e in self.kc.admin_events("corp", operationType="CREATE")
                    if e["authDetails"]["ipAddress"] == ip and e.get("resourcePath", "").startswith("users/")
                    and f'"{names[0].split(".")[0]}.' in e.get("representation", "")]
            alerted(label, "M09", self.engine, pick(events, "user_created", source_ip=ip), "identity_monitor", "bulk_identity_creation",
                    severities, f"partial import made {len(said)} CREATE admin events at users/{{id}} from {ip}, resource type "
                    f"{sorted({e['resourceType'] for e in said})}", len(said) == len(names))
        self.spray_names = [f"staff.{a}{b}" for a in "abc" for b in "abcdefghijklmnopqrst"]

    def roles(self):
        def holds(user_id, path="realm"):
            return [r["name"] for r in self.kc.admin("GET", f"/admin/realms/corp/users/{user_id}/role-mappings/{path}")]

        carol, ralph, mallory = self.user("finance.lead"), self.user("realm.operator"), self.user("support.agent")
        self.ship()
        self.kc.give_role("corp", carol, "admin")
        events = self.ship()
        alerted("admin role granted", "M09", self.engine, pick(events, "role_change", user_id=carol), "identity_monitor",
                "privilege_escalation", ("HIGH", "CRITICAL"), f"user holds realm roles {holds(carol)}", "admin" in holds(carol))

        self.kc.give_realm_admin("corp", ralph)
        events = self.ship()
        # Since 26.x the admin API takes only tokens of admin-cli and the admin console.
        token = self.kc.tokens("corp", "realm.operator", self.secret, DESK, "admin-cli")["access_token"]
        managed = len(self.kc.admin("GET", "/admin/realms/corp/users?max=200", ip=DESK, token=token))
        alerted("Keycloak's realm-admin role granted", "M09", self.engine, pick(events, "role_change", user_id=ralph), "identity_monitor",
                "privilege_escalation", BAD, f"role realm-admin, and with it the user read {managed} accounts over the admin API", managed > 50)
        self.ship()

        self.kc.give_realm_admin("corp", mallory)
        token = self.kc.tokens("corp", "support.agent", self.secret, THIEF, "admin-cli")["access_token"]
        self.ship()
        self.kc.give_role("corp", mallory, "admin", ip=THIEF, token=token)
        events = self.ship()
        said = [e for e in self.kc.admin_events("corp", resourceType="REALM_ROLE_MAPPING")
                if e["authDetails"]["userId"] == mallory and e["resourcePath"].startswith(f"users/{mallory}/")]
        alerted("user grants the admin role to their own account", "M09", self.engine, pick(events, "role_change", user_id=mallory),
                "identity_monitor", "self_privilege_grant", ("CRITICAL",), f"{len(said)} role mapping where actor and account are the same ID",
                len(said) == 1)

    def changes(self):
        erin, frank = self.user("office.worker"), self.user("payroll.clerk")
        self.ship()
        new = password()
        self.kc.browser("corp", "office.worker", self.secret, DESK, action="UPDATE_PASSWORD", new_password=new)
        events = self.ship()
        said = self.kc.events("corp", type="UPDATE_PASSWORD", userId=erin)
        quiet("person changes their own password", "M09", self.engine, pick(events, user_id=erin), f"{len(said)} UPDATE_PASSWORD", bool(said))

        self.kc.browser("corp", "office.worker", new, DESK, action="UPDATE_PROFILE", profile={
            "username": "office.worker", "email": "office.worker@personal.example", "firstName": "Test", "lastName": "Person"})
        events = self.ship()
        said = [e for e in self.kc.events("corp", userId=erin) if (e.get("details") or {}).get("updated_email")]
        alerted("person changes their own mail address", "M09", self.engine, pick(events, "email_changed", user_id=erin), "identity_monitor",
                "account_mutation", ("LOW", *BAD), f"{[e['type'] for e in said]} with previous and new address", bool(said))

        self.kc.change_user("corp", frank, ip=THIEF, email="payroll.clerk@collector.example")
        events = self.ship()
        address = self.kc.admin("GET", f"/admin/realms/corp/users/{frank}")["email"]
        alerted("another person changes the mail address", "M09", self.engine, pick(events, "email_changed", user_id=frank),
                "identity_monitor", "account_mutation", ("HIGH", "CRITICAL"), f"address is now {address}", address.endswith("@collector.example"))

        self.kc.admin("PUT", f"/admin/realms/corp/users/{frank}/reset-password",
                      {"type": "password", "value": password(), "temporary": False}, ip=THIEF)
        events = self.ship()
        said = [e for e in self.kc.admin_events("corp", operationType="ACTION") if e["resourcePath"] == f"users/{frank}/reset-password"]
        alerted("password reset after the address change", "M09", self.engine, pick(events, "password_reset", user_id=frank),
                "identity_monitor", "account_mutation", ("CRITICAL",), f"{len(said)} reset-password by another account", len(said) == 1)

    def offboarding(self):
        gina, hugo, ivan = self.user("sales.one"), self.user("sales.two"), self.user("sales.three")
        held = {name: self.kc.tokens("corp", name, self.secret, HOME) for name in ("sales.one", "sales.two", "sales.three")}
        self.ship()

        self.kc.change_user("corp", gina, enabled=False)
        login = self.kc.login("corp", "sales.one", self.secret, HOME)
        renew = self.kc.refresh("corp", held["sales.one"]["refresh_token"], HOME)
        events = self.ship()
        errors = [(e["type"], e.get("error")) for e in self.kc.events("corp", userId=gina) if e["type"].endswith("_ERROR")]
        quiet("refused sign-in of a disabled account", "M09", self.engine, pick(events, "auth_failure", user_id=gina),
              f"login {login[0]}, refresh {renew[0]}, recorded {errors}", login[0] >= 400 and renew[0] >= 400 and bool(errors))
        ids = self.use_token(held["sales.one"], HOME)
        enabled = self.kc.admin("GET", f"/admin/realms/corp/users/{gina}")["enabled"]
        alerted("disabled account: its token is still used", "M09", self.engine, ids, "identity_monitor", "offboarded_account_active",
                ("CRITICAL",), f"account enabled={enabled}, the application accepted the signed, unexpired token", enabled is False)

        self.kc.admin("POST", f"/admin/realms/corp/users/{hugo}/logout")
        self.ship()
        sessions = self.kc.admin("GET", f"/admin/realms/corp/users/{hugo}/sessions")
        ids = self.use_token(held["sales.two"], HOME)
        alerted("logged out by an administrator: the token is still used", "M07", self.engine, ids, "auth_fortress", "session_used_after_end",
                ("HIGH", "CRITICAL"), f"user has {len(sessions)} sessions left, the application accepted the token", sessions == [])

        self.kc.change_user("corp", ivan, enabled=False)
        self.ship()
        self.kc.change_user("corp", ivan, enabled=True)
        self.kc.tokens("corp", "sales.three", self.secret, HOME)
        events = self.ship()
        said = self.kc.events("corp", type="LOGIN", userId=ivan)
        quiet("enabled again and signs in", "M09", self.engine, pick(events, user_id=ivan), f"{len(said)} LOGIN events", len(said) == 2)

    def reuse(self):
        first = self.user("intern.desk")
        held = self.kc.tokens("corp", "intern.desk", self.secret, HOME)
        self.ship()
        self.kc.admin("DELETE", f"/admin/realms/corp/users/{first}")
        self.ship()
        gone = self.kc.http("GET", f"/admin/realms/corp/users/{first}", token=self.kc.token)[0]
        ids = self.use_token(held, HOME)
        alerted("deleted account: its token is still used", "M09", self.engine, ids, "identity_monitor", "offboarded_account_active",
                ("CRITICAL",), f"the account answers {gone}, the application accepted the token", gone == 404)
        second = self.user("intern.desk")
        events = self.ship()
        alerted("the name goes to a new account", "M09", self.engine, pick(events, "user_created", user_id=second), "identity_monitor",
                "account_name_reused", ("HIGH", "CRITICAL"), "same user name, another ID", first != second)

    def service_accounts(self):
        codes = [self.kc.grant("corp", DESK, grant_type="client_credentials", client_id="backup")[0] for _ in range(3)]
        events = self.ship()
        said = self.kc.events("corp", type="CLIENT_LOGIN", clientId="backup")
        quiet("service account fetches tokens", "M09", self.engine, pick(events, "service_account_activity"),
              f"{len(said)} CLIENT_LOGIN", codes == [200] * 3 and len(said) == 3)

        account = said[0]["userId"]
        record = self.kc.admin("GET", f"/admin/realms/corp/users/{account}")
        # Can the account be used like a person? Keycloak decides. A refusal is not a pass of 1-SEC.
        secret = password()
        refused = []
        for method, path, data in (("PUT", "reset-password", {"type": "password", "value": secret, "temporary": False}),
                                   ("POST", "impersonation", None)):
            self.kc.admin("GET", "/admin/realms/corp")  # a fresh administrator token
            status, _, body = self.kc.http(method, f"/admin/realms/corp/users/{account}/{path}", data=data, ip=THIEF, token=self.kc.token)
            refused.append(status == 400)
            print(f"NOTE M09/M07: Keycloak answers {status} to {path} for {record['username']}: {body.decode(errors='replace')[:160]}", flush=True)
        login = self.kc.login("corp", record["username"], secret, THIEF)
        print(f"NOTE M09/M07: a password sign-in of this service account answers {login[0]} {login[1].get('error_description')}", flush=True)
        if not (all(refused) and login[0] >= 400):
            check("M09", False, "Keycloak now lets a service account be used like a person: add the engine checks for it")
        else:
            print("NOTE M09/M07: not tested, because Keycloak cannot do it: service account signs in like a person", flush=True)
        self.ship()

    def guessing(self):
        oscar = self.user("warehouse.lead")
        self.ship()
        codes = [self.kc.login("corp", "warehouse.lead", password(), GUESSER)[0] for _ in range(15)]
        events = self.ship()
        said = self.kc.events("corp", type="LOGIN_ERROR", ipAddress=GUESSER)
        alerted("many wrong passwords for one account from one address", "M07", self.engine, pick(events, "auth_failure", source_ip=GUESSER),
                "auth_fortress", "brute_force", ("HIGH", "CRITICAL"), f"{len(said)} LOGIN_ERROR for user {oscar[:8]} from {GUESSER}, "
                f"token endpoint answered {sorted(set(codes))}",
                len(said) == 15 and {(e.get("error"), e.get("userId")) for e in said} == {("invalid_user_credentials", oscar)}
                and all(c >= 400 for c in codes))

        for name in self.spray_names:
            self.kc.login("corp", name, password(), SPRAYER)
        events = self.ship()
        said = self.kc.events("corp", type="LOGIN_ERROR", ipAddress=SPRAYER)
        accounts = len({e["details"]["username"] for e in said})
        ids = pick(events, "auth_failure", source_ip=SPRAYER)
        for label, kind in (("one address tries many accounts", "password_spray"), ("stuffing many accounts", "credential_stuffing")):
            alerted(label, "M07", self.engine, ids, "auth_fortress", kind, ("CRITICAL",),
                    f"{len(said)} LOGIN_ERROR for {accounts} accounts from {SPRAYER}", accounts == 60)

        self.kc.tokens("corp", self.spray_names[0], self.secret, SPRAYER)
        events = self.ship()
        said = self.kc.events("corp", type="LOGIN", ipAddress=SPRAYER)
        alerted("a sign-in succeeds after the guessing", "M07", self.engine, pick(events, "auth_success", source_ip=SPRAYER), "auth_fortress",
                "post_bruteforce_login", ("HIGH", "CRITICAL"), f"{len(said)} LOGIN from {SPRAYER}", len(said) == 1)

    def restart(self):
        paula, quinn = self.user("legal.one"), self.user("legal.two")
        held = self.kc.tokens("corp", "legal.one", self.secret, HOME)
        self.kc.tokens("corp", "legal.two", self.secret, HOME)
        self.ship()
        self.kc.change_user("corp", paula, enabled=False)
        self.kc.admin("DELETE", f"/admin/realms/corp/users/{quinn}")
        self.ship()
        self.engine.stop()
        self.engine.start()

        ids = self.use_token(held, HOME)
        enabled = self.kc.admin("GET", f"/admin/realms/corp/users/{paula}")["enabled"]
        alerted("after a restart: a disabled account is still known", "M09", self.engine, ids, "identity_monitor",
                "offboarded_account_active", ("CRITICAL",), f"disabled before the restart, enabled={enabled}", enabled is False)
        again = self.user("legal.two")
        events = self.ship()
        alerted("after a restart: a reused name is still known", "M09", self.engine, pick(events, "user_created", user_id=again),
                "identity_monitor", "account_name_reused", ("HIGH", "CRITICAL"), "deleted before the restart, same name, another ID", again != quinn)


def workday(kc):
    """An ordinary day in a small office, on an engine of its own."""
    engine = engine_for("office")
    with engine:
        kc.new_realm("office")
        adapter = Adapter(kc, "office")
        secret = password()
        staff = ["desk.one", "desk.two", "desk.three", "desk.four"]
        ids = {name: kc.new_user("office", name, secret) for name in staff}
        for user_id in ids.values():
            kc.give_role("office", user_id, "staff")
        ship(adapter, engine)

        kc.browser("office", "desk.one", secret, "10.20.0.21")
        second = kc.browser("office", "desk.two", secret, "10.20.0.22", wrong=password())  # one typing mistake
        kc.browser("office", "desk.three", secret, "10.20.0.23", action="UPDATE_PASSWORD", new_password=password())
        kc.browser("office", "desk.four", secret, HOME)
        ship(adapter, engine)
        temporary = password()
        new_hire = kc.new_user("office", "new.starter", temporary, temporary=True)
        kc.give_role("office", new_hire, "staff")
        first = kc.browser("office", "new.starter", temporary, "10.20.0.24", new_password=password())
        renewed = kc.refresh("office", first["refresh_token"], "10.20.0.24")[0]
        kc.http("POST", "/realms/office/protocol/openid-connect/logout",
                form={"client_id": "portal", "refresh_token": second["refresh_token"]}, ip="10.20.0.22")
        kc.grant("office", DESK, grant_type="client_credentials", client_id="backup")
        ship(adapter, engine)
        time.sleep(3)  # alerts that join several others come a moment later

        said = collections.Counter(e["type"] for e in kc.events("office"))
        print("office login events:", dict(said), flush=True)
        day = {e["id"] for e in adapter.sent}
        ordinary = said["LOGIN"] == 5 and said["LOGIN_ERROR"] == 1 and said["UPDATE_PASSWORD"] == 2 and said["LOGOUT"] == 1 and said["CLIENT_LOGIN"] == 1 and said["REFRESH_TOKEN"] == 1 and renewed == 200
        # One alert is about this runner's own file watching, not about anything the office did.
        host = [a for a in engine.alerts("runtime_watcher") if a["type"] == "file_integrity_coverage"]
        for a in host:
            print(f"NOTE M09: not counted, about the runner itself: {a['severity']} {a['title']}: {a['description']}", flush=True)
        loud = [a for a in engine.alerts() if a["severity"] in BAD and a["id"] not in {h["id"] for h in host}]
        expect("an ordinary workday", "M09", ordinary and len(day) > 15 and not loud,
               f"Keycloak: {dict(said)}; {len(day)} events sent; want nothing of MEDIUM or worse; got {seen(loud)}"
               f" (all alerts: {seen(engine.alerts())})")
        # The same engine does speak up when something is wrong, so the silence above means something.
        kc.give_role("office", ids["desk.one"], "admin")
        events = ship(adapter, engine)
        alerted("the workday engine reports an admin grant", "M09", engine, pick(events, "role_change"), "identity_monitor",
                "privilege_escalation", ("HIGH", "CRITICAL"), "realm role admin granted", bool(events))
        report(adapter)


def report(adapter):
    print(f"{adapter.realm}: event types sent {dict(collections.Counter(e['type'] for e in adapter.sent))}", flush=True)
    print(f"{adapter.realm}: Keycloak events not mapped {dict(adapter.ignored)}", flush=True)
    print(f"{adapter.realm}: detail keys per login event {({k: sorted(v) for k, v in adapter.detail_keys.items()})}", flush=True)


PLANNED = [
    "users made one by one", "bulk creation at the office", "bulk creation from the internet", "admin role granted",
    "Keycloak's realm-admin role granted", "user grants the admin role to their own account", "person changes their own password",
    "person changes their own mail address", "another person changes the mail address", "password reset after the address change",
    "refused sign-in of a disabled account", "disabled account: its token is still used",
    "logged out by an administrator: the token is still used", "enabled again and signs in", "deleted account: its token is still used",
    "the name goes to a new account", "service account fetches tokens", "many wrong passwords for one account from one address",
    "one address tries many accounts", "stuffing many accounts", "a sign-in succeeds after the guessing",
    "after a restart: a disabled account is still known", "after a restart: a reused name is still known", "an ordinary workday",
    "the workday engine reports an admin grant",
]


def section(name, body, *args):
    """A part that stops early fails, and the other parts still run."""
    print(f"--- {name}", flush=True)
    try:
        body(*args)
    except Exception as error:
        check("M09", False, f"{name} did not finish: {type(error).__name__}: {str(error)[:600]}")


def main():
    kc = Keycloak()
    try:
        kc.start()
        engine = engine_for("corp")
        with engine:
            run = Scenarios(kc, engine)
            for part in (run.creation, run.roles, run.changes, run.offboarding, run.reuse, run.service_accounts, run.guessing, run.restart):
                section(part.__name__, part)
            report(run.adapter)
        section("workday", workday, kc)
    finally:
        kc.stop()
        for label in PLANNED:
            if label not in DONE:
                check("M09", False, f"{label}: not checked")


if __name__ == "__main__":
    run_row("M09", main)
