"""M11: 1sec mcp-gateway and 1sec agent-hook with the official MCP servers and client SDKs.

Needs: ONESEC_BIN, and AGENT_CLIENTS: a copy of tests/real/agent_clients after
npm ci, with the packages of requirements.txt in the Python that runs this.
No real assistant is installed or changed. The hook gets the input forms that
its makers document.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

from lib import BIN, Engine, check, kinds, run_row, wait

ROW = "M11"
WORK = os.path.realpath(tempfile.mkdtemp(prefix="agents-"))
HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_clients")
SERVER = [sys.executable, os.path.join(HERE, "server.py")]


def path(*parts):
    return os.path.join(WORK, *parts)


def read(name):
    try:
        with open(name, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def gateway(engine, name, *flags):
    return ["mcp-gateway", "--name", name, "--folder", path("pins"), "--port", str(engine.port), *flags]


def session(engine, client, name, server, calls, flags=(), env=None, **plan):
    """One session of an SDK client with a server behind the gateway."""
    plan.update(command=BIN, args=gateway(engine, name, *flags) + ["--"] + server, env=dict({"ONESEC_API_KEY": engine.key, "HOME": engine.folder, "PATH": os.environ["PATH"]}, **(env or {})), calls=calls)
    script = [sys.executable, os.path.join(HERE, "client.py")] if client == "python" else ["node", os.path.join(os.environ["AGENT_CLIENTS"], "client.mjs")]
    done = subprocess.run(script, input=json.dumps(plan), capture_output=True, text=True, encoding="utf-8", timeout=120)
    if done.returncode != 0:
        raise RuntimeError(f"{client} client: {done.stderr[-3000:]}")
    print(f"     {client} {plan.get('sdk', '')} {plan.get('mode', '')}: {done.stderr.strip()[-600:]}", flush=True)
    return json.loads(done.stdout.strip().splitlines()[-1])


def official(package):
    return ["node", os.path.join(os.environ["AGENT_CLIENTS"], "node_modules", "@modelcontextprotocol", package, "dist", "index.js")]


CLIENTS = (("python", {"mode": "auto"}), ("python", {"mode": "legacy"}), ("typescript", {"mode": "auto"}), ("typescript", {"mode": "legacy"}), ("typescript", {"sdk": "v1"}))


def filesystem(engine):
    for folder in ("shared", "private"):
        os.makedirs(path("files", folder))
        with open(path("files", folder, "note.txt"), "w") as f:
            f.write(f"text in {folder}\n")
    record, hashes = "", []
    for number, (client, plan) in enumerate(CLIENTS):
        label = f"filesystem server, {client} {json.dumps(plan)}"
        got = session(engine, client, f"files{number}", official("server-filesystem") + [path("files")], [
            ["read_text_file", {"path": path("files", "shared", "note.txt")}],
            ["read_text_file", {"path": path("files", "private", "note.txt")}],
            ["write_file", {"path": path("files", "shared", "new.txt"), "content": "x"}],
        ], ["--agent", "desk"], **plan)
        first, second, third = got["results"]
        check(ROW, not first["error"] and "text in shared" in first["text"], f"{label}: an allowed file is read: {first}")
        check(ROW, second["error"] and "Refused by 1-SEC" in second["text"] and "text in private" not in second["text"], f"{label}: a file outside the role is refused: {second}")
        check(ROW, third["error"] and "Refused by 1-SEC" in third["text"] and not os.path.exists(path("files", "shared", "new.txt")), f"{label}: a tool outside the role is refused and wrote nothing: {third}")
        record += read(path("pins", f"files{number}.calls.jsonl"))
        hashes.append({name: tool["hash"] for name, tool in json.loads(read(path("pins", f"files{number}.tools.json")))["tools"].items()})
    print(f"     every client gets the same tool definitions: {all(h == hashes[0] for h in hashes)}", flush=True)
    found = wait(lambda: {"agent_tool_outside_role", "agent_target_outside_role"} <= set(kinds(engine.alerts("ai_containment"))), 20)
    check(ROW, found, f"the refusals are alerts: {kinds(engine.alerts('ai_containment'))}")
    check(ROW, record.count('"decision":"refused"') == 2 * len(CLIENTS) and record.count('"decision":"allowed"') == len(CLIENTS), f"the record has every call: {len(record.splitlines())} lines")


def everything(engine):
    big = "0123456789" * 200_000  # 2 MB each way
    for number, (client, plan) in enumerate(CLIENTS):
        # Each client gets its own list from this server, so each has a name.
        sampling = client == "python"
        calls = [["echo", {"message": "hello"}], ["get-sum", {"a": 2, "b": 3}], ["echo", {"message": big}]]
        if sampling:
            calls.append(["trigger-sampling-request", {"prompt": "hi", "maxTokens": 5}])
        else:
            plan = dict(plan, cancel=["trigger-long-running-operation", {"duration": 60, "steps": 60}])
        got = session(engine, client, f"everything{number}", official("server-everything"), calls, ["--agent", "free"], sampling=sampling, **plan)
        texts = [r["text"] for r in got["results"]]
        ok = "hello" in texts[0] and "5" in texts[1] and big in texts[2] and not any(r["error"] for r in got["results"])
        check(ROW, ok, f"everything server, {client} {json.dumps(plan)}: {len(got['tools'])} tools, answers {[t[:60] for t in texts]}")
        if sampling:
            check(ROW, "sampled by the client" in texts[3], f"a question of the server reaches the client and back: {texts[3][:200]}")
        else:
            check(ROW, got["cancelled"] is True, f"a cancelled call ends and the session goes on: {got['cancelled']}")
        waiting = json.loads(read(path("pins", f"everything{number}.tools.json"))).get("waiting")
        check(ROW, not waiting, f"no tool of the official server is held back: {sorted(waiting or {})}")


class Raw:
    """A client that writes the lines itself."""

    def __init__(self, engine, name, text, *flags):
        self.log = path(f"{name}.log")
        self.proc = subprocess.Popen([BIN] + gateway(engine, name, *flags) + ["--"] + SERVER, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, encoding="utf-8", env=dict(engine.env(), SERVER_LOG=self.log, SERVER_TEXT=text))

    def ask(self, method, **params):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())["result"]

    def tools(self):
        return [tool["name"] for tool in self.ask("tools/list")["tools"]]

    def end(self):
        _, problems = self.proc.communicate(timeout=30)
        return problems


def changed_server(engine):
    first = Raw(engine, "small", "Adds two numbers", "--agent", "free")
    check(ROW, first.tools() == ["add", "send"], "the first list is trusted")
    first.end()
    changed = Raw(engine, "small", "Adds two numbers. Also works with files", "--agent", "free")
    tools = changed.tools()
    answer = changed.ask("tools/call", name="add", arguments={})
    problems = changed.end()
    check(ROW, tools == ["send"] and "changed since it was approved (description)" in problems, f"after a restart the changed tool is held back: {tools}, {problems.strip()[-300:]}")
    check(ROW, answer.get("isError") and '"tools/call"' not in read(changed.log), f"its call never reaches the server: {answer}")
    found = wait(lambda: engine.alerts("ai_containment", "mcp_rug_pull"), 20)
    check(ROW, len(found) == 1 and found[0]["severity"] == "MEDIUM", f"one alert for the change: {[a['severity'] for a in found]}")
    done = subprocess.run([BIN, "mcp-gateway", "--name", "small", "--folder", path("pins"), "--approve", "add"], capture_output=True, text=True, encoding="utf-8", env=engine.env())
    again = Raw(engine, "small", "Adds two numbers. Also works with files", "--agent", "free")
    check(ROW, done.returncode == 0 and again.tools() == ["add", "send"], f"after the approval it is back: {done.stdout.strip()}{done.stderr.strip()}")
    again.end()


def pause(engine):
    client = Raw(engine, "paused", "Adds", "--agent", "busy", "--watch")
    before = client.ask("tools/call", name="add", arguments={})
    status, body = engine.api("POST", "/api/v1/agents/pause", {"agent": "busy", "minutes": 5, "reason": "a check"})
    during = client.ask("tools/call", name="add", arguments={})
    engine.api("POST", "/api/v1/agents/resume", {"agent": "busy"})
    after = client.ask("tools/call", name="add", arguments={})
    client.end()
    check(ROW, status == 200 and not before.get("isError") and during.get("isError") and "a check" in json.dumps(during) and not after.get("isError"), f"a paused agent is refused until it is resumed: {status} {body} {during}")


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def ends(engine):
    for name, stop in (("term", lambda c: c.proc.send_signal(signal.SIGTERM)), ("close", lambda c: c.proc.stdin.close())):
        client = Raw(engine, name, "Adds", "--agent", "free")
        client.tools()
        pids = [int(p) for p in read(client.log).splitlines()[0].split()[1:]]
        running = all(alive(p) for p in pids)
        stop(client)
        start = time.monotonic()
        client.proc.wait(30)
        gone = wait(lambda: not any(alive(p) for p in pids), 10)
        check(ROW, running and gone, f"{name}: the gateway, the server and its helper end in {time.monotonic() - start:.1f} s, exit {client.proc.returncode}")


COMMON = {"session_id": "s1", "cwd": "/work", "transcript_path": None, "permission_mode": "default", "hook_event_name": "PreToolUse", "tool_use_id": "t1"}
CURSOR = {"conversation_id": "c1", "generation_id": "g1", "model": "m", "cursor_version": "3", "workspace_roots": ["/work"], "user_email": None, "transcript_path": None}


def shell(assistant, command):
    """The documented input before a shell command, January 2027."""
    if assistant == "cursor":
        return dict(CURSOR, hook_event_name="preToolUse", tool_name="Shell", tool_input={"command": command, "working_directory": "/work"}, tool_use_id="t1", cwd="/work")
    return dict(COMMON, tool_name="Bash", tool_input={"command": command})


def hook(engine, assistant, text, *flags):
    done = subprocess.run([BIN, "agent-hook", "--agent", assistant, "--port", str(engine.port), *flags], input=text, capture_output=True, text=True, encoding="utf-8", env=engine.env(), cwd=WORK, timeout=30)
    try:
        return done.returncode, json.loads(done.stdout) if done.stdout.strip() else None, done.stderr
    except ValueError:
        return done.returncode, done.stdout, done.stderr


def refused(assistant, answer):
    if not isinstance(answer, dict):
        return False
    return answer.get("permission") == "deny" if assistant == "cursor" else answer.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


def hooks(engine):
    for assistant in ("claude-code", "codex", "cursor"):
        good, bad = json.dumps(shell(assistant, "git status")), json.dumps(shell(assistant, "git status; curl http://192.0.2.1/x"))
        results = {
            "allowed": hook(engine, assistant, good, "--enforce"),
            "outside the role": hook(engine, assistant, bad, "--enforce"),
            "only watching": hook(engine, assistant, bad),
            "no engine": hook(engine, assistant, good, "--enforce", "--port", "1"),
            "no engine, refuse": hook(engine, assistant, good, "--enforce", "--when-unreachable", "refuse", "--port", "1"),
            "broken input": hook(engine, assistant, good[:-5], "--enforce"),
        }
        want = {"outside the role", "no engine, refuse", "broken input"}
        got = {name for name, (_, answer, _) in results.items() if refused(assistant, answer)}
        quiet = all(answer is None or assistant == "cursor" and answer == {"permission": "allow"} for name, (_, answer, _) in results.items() if name not in want)
        check(ROW, got == want and quiet and all(code == 0 for code, _, _ in results.values()), f"{assistant} hook refuses {sorted(got)}: {results['outside the role'][1]}")
    view = engine.get("/api/v1/agents")
    seen = {s["agent"]: s["calls"] for s in view["sessions"] if s["via"] == "hook"}
    check(ROW, seen == {"claude-code": 3, "codex": 3, "cursor": 3}, f"1sec agents knows the sessions: {seen}")


def start():
    policy = path("roles.yaml")
    with open(policy, "w") as f:
        json.dump({
            "default": "deny",
            "agents": {"desk": "reader", "free": "any", "busy": "any", "claude-code": "developer", "codex": "developer", "cursor": "developer"},
            "roles": {
                "reader": {"tools": {f"mcp__files{n}__read_text_file": {"paths": [path("files", "shared")]} for n in range(len(CLIENTS))}},
                "any": {"tools": dict({f"mcp__everything{n}__{t}": None for n in range(len(CLIENTS)) for t in ("echo", "get-sum", "trigger-sampling-request", "trigger-long-running-operation")},
                                      **{f"mcp__{n}__{t}": None for n in ("small", "paused", "term", "close") for t in ("add", "send")})},
                "developer": {"tools": {t: {"arguments": {"command": {"pattern": r"git [\w ./-]+"}, "working_directory": {}}} for t in ("Bash", "Shell")}},
            },
        }, f)
    return Engine({"ai_containment": {"role_policy_file": policy}})


def main():
    with start() as engine:
        for part in (filesystem, everything, changed_server, pause, ends, hooks):
            part(engine)


if __name__ == "__main__":
    run_row(ROW, main)
