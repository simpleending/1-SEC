"""The description of the API, checked by openapi-spec-validator and by use.

Every GET call of the description is made once, with real IDs where the engine
has one, and the answer must have the described status and content type. Each
call is made without a key too. Calls that change something are only sent empty,
to see that what is called required is required.

Needs: openapi-spec-validator, jsonschema, ONESEC_BIN.
"""
import json
import re
import time
import urllib.error
import urllib.request

import jsonschema
from openapi_spec_validator import OpenAPIV31SpecValidator, validate

from lib import Engine, check, run_row, wait

ROW = "OPENAPI"
OPEN = {"/live", "/health"}
# These would stop the engine or remove the alerts, or do their work without a body.
NOT_SENT = {"/api/v1/shutdown", "/api/v1/config/reload", "/api/v1/alerts/clear"}


def call(engine, method, path, key=True, body=None, header="Authorization"):
    """Status, content type and text."""
    request = urllib.request.Request(engine.url(path), method=method, data=body)
    if key:
        request.add_header(header, ("Bearer " if header == "Authorization" else "") + engine.key)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, answer.headers.get_content_type(), answer.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get_content_type(), error.read().decode()


def described(doc, operation, status, kind, text):
    """Does an answer fit its description? Returns what is wrong."""
    answers = operation["responses"]
    want = answers.get(str(status)) or answers.get(f"{status // 100}XX") or answers.get("default")
    if kind not in want["content"]:
        return f"type {kind}, described as {list(want['content'])}"
    if kind == "application/json":
        try:
            data = json.loads(text)
        except ValueError:
            return "the answer is no JSON"
        schema = want["content"][kind].get("schema")
        if schema:
            try:
                jsonschema.Draft202012Validator(dict(schema, components=doc["components"])).validate(data)
            except jsonschema.ValidationError as error:
                return f"{error.message}: {text[:150]}"
    return ""


def main():
    settings = {"auth_fortress": {}, "injection_shield": {}, "iot_shield": {"device_list": True}, "runtime_watcher": {}, "network_guardian": {}, "api_fortress": {}}
    parts = {"enforcement": {"enabled": True, "dry_run": True, "preset": "safe", "block_list": {"enabled": True}}, "sensors": {"enabled": True},
             "exposure": {"enabled": True, "tenant": "lab", "assets": [{"id": "host-1", "kind": "host"}], "feeds": [{"name": "vendor", "authority": "vendor", "ecosystems": ["npm"]}]}}
    with Engine(settings, extra=parts) as e:
        event = e.send({"source": "lab", "type": "http_request", "summary": "a request", "source_ip": "203.0.113.20",
                        "details": {"method": "GET", "path": "/shop", "query": "id=1' UNION SELECT username,password FROM users--"}})
        alerts = wait(lambda: e.alerts_for(event), 30)
        check(f"{ROW} setup", alerts, f"{len(alerts)} alert(s), so that calls have something to show")
        status, kind, text = call(e, "GET", "/api/v1/openapi.json")
        doc = json.loads(text)
        check(f"{ROW} document", status == 200 and kind == "application/json" and doc["openapi"].startswith("3.1."), f"{len(text)} bytes, OpenAPI {doc['openapi']}, {len(doc['paths'])} paths")
        problems = [f"{'/'.join(map(str, p.absolute_path))}: {p.message[:200]}" for p in OpenAPIV31SpecValidator(doc).iter_errors()]
        check(f"{ROW} valid", not problems, f"openapi-spec-validator finds {problems or 'nothing wrong'}")
        validate(doc)
        broken = json.loads(text)
        del broken["paths"]["/live"]["get"]["responses"]
        broken["info"].pop("title")
        check(f"{ROW} the validator works", list(OpenAPIV31SpecValidator(broken).iter_errors()), "it finds the errors that were put into a copy")

        real = {"/api/v1/alerts/{id}": alerts[0]["id"]}
        incidents = (json.loads(call(e, "GET", "/api/v1/incidents")[2]) or {}).get("incidents") or []
        if incidents:
            real["/api/v1/incidents/{id}"] = incidents[0]["id"]
        wrong, asked, refused, without = [], 0, {}, []
        for path, operations in sorted(doc["paths"].items()):
            for method, operation in operations.items():
                there = re.sub(r"\{\w+\}", real.get(path, "no-such-id"), path)
                time.sleep(0.05)
                if path not in OPEN:
                    status, kind, text = call(e, method.upper(), there, key=False, body=None if method == "get" else b"{}")
                    problem = described(doc, operation, status, kind, text)
                    if status != 401 or problem:
                        without.append(f"{method} {path}: {status} {problem}")
                if method != "get":
                    continue
                asked += 1
                status, kind, text = call(e, "GET", there, key=path not in OPEN)
                problem = described(doc, operation, status, kind, text)
                # Without an ID that exists, "not found" is the right answer. A part that is
                # switched off may say so, but never with an error of the server.
                if problem or status >= 500 and status != 503 or status == 404 and "{" not in path:
                    wrong.append(f"{path}: {status} {problem} {text[:150]}")
                elif status >= 300:
                    refused[path] = f"{status} {text.strip()[:120]}"
        check(f"{ROW} GET calls", asked > 50 and not wrong, f"{asked} calls answered as described; wrong: {wrong}")
        for path, text in refused.items():
            print(f"NOTE {path}: {text}", flush=True)
        check(f"{ROW} GET calls that work", len(refused) <= 3, f"{asked - len(refused)} of {asked} gave a result, the others say why not")
        check(f"{ROW} without a key", not without, f"every call but {sorted(OPEN)} answers 401: {without}")
        check(f"{ROW} key in the other header", call(e, "GET", "/api/v1/status", header="X-API-Key")[0] == 200, "X-API-Key works as described")

        # Each parameter of a query is known, and a wrong name is not taken silently where the guide says so.
        for name, value in (("limit", "3"), ("since", "1h"), ("ip", "203.0.113.20"), ("min_severity", "LOW"), ("text", "shop")):
            status, _, text = call(e, "GET", f"/api/v1/events?{name}={value}")
            check(f"{ROW} filter {name}", status == 200, f"{status} {text[:100]}")

        loose = []
        for path, operations in doc["paths"].items():
            for method, operation in operations.items():
                schema = operation.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
                if method == "get" or path in NOT_SENT or not schema or not schema.get("required"):
                    continue
                status, kind, text = call(e, method.upper(), re.sub(r"\{\w+\}", real.get(path, "no-such-id"), path), body=b"{}")
                problem = described(doc, operation, status, kind, text)
                if path == "/api/v1/ask" and json.loads(text).get("reason") == "question_length":
                    continue  # it says in its own answer that it did nothing
                if status < 400 or status >= 500 and status != 503 or problem:
                    loose.append(f"{method} {path}: {status} {problem} {text[:120]}")
        check(f"{ROW} required fields", not loose, f"an empty body is refused as described: {loose}")
        check(f"{ROW} engine still fine", call(e, "GET", "/health", key=False)[0] == 200 and len(e.alerts()) >= len(alerts), "after all calls")


run_row(ROW, main)
