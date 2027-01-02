"""1sec check --ai-tools and the repeated check, next to real assistants.

Claude Code, Codex and Gemini CLI come from npm, each file compared with its
SHA-512. Nobody signs in and no question is asked. Servers are added with the
own commands of the assistants, and their own lists are the truth.

Needs: node, ONESEC_BIN, and a throwaway computer: it changes the settings in
the home folder of this account.
"""
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

from lib import BIN, Engine, check, run_row, sh, wait

ROW = "A2-ai-tools"
SYSTEM = {"Linux": "linux-x64", "Darwin": "darwin-arm64", "Windows": "win32-x64"}[platform.system()]
CLAUDE, CODEX, GEMINI = "2.1.358", "0.180.0", "0.74.1"
SHA512 = {
    "claude linux-x64": "hJzq7K+oWwLZAe6VlpCAvk2WE3ZQKybzSveBE3a+9VD5ICQHkoc+J5wu1aiabJuTafMImHES9i9CQYI6LfF1KA==",
    "claude win32-x64": "b9yS5gEnQTGbNsu3FIhbqlgQ9g7Yplc9VCZWuOHR2Y4Wc996iZ/u8+3BE8W2IkPGn0+iqnaX/7gQ+NZbL3OHGA==",
    "claude darwin-arm64": "ygAGn2BPSlrr3kACiuPG5P3keIb4MEJaUFVWIdquH2Y+3cTrIwWKCowp1HqBfQi3UUS+q0YCMK0v3LqucM0Q2A==",
    "codex linux-x64": "J4NDVus5omTCK+onN+a8KFUcXmP2ddc3FB/FPikrGQfIU5eJyMZ/5gu5bvp49+9pbbvx2YwO6VDMqmT+arcyQg==",
    "codex win32-x64": "d2lvL89PG2IqUOoF66EeGOUP9swhXcXDrjcEUqf0oEwa6jUWbGGpi6pnZWugr4UsqsHNcPgMlA5JnHINRH6g0Q==",
    "codex darwin-arm64": "19IG8fNGmwNPqdkP9EusfDJKCP1iexr+WqpgUMSBD5fSstK25p4G+g4w43G1Mlu286PI+nFEDWyA1bjVSTxAJA==",
    "gemini": "QeBEtT+qh/1nqv+MxV6gGlGNzitJ0X5B2cy77vmAz35vlcwxYYGua1H7KsSn38MUsEceL7IqV7Ok/kgoAb/ZJg==",
}
WORK = os.path.realpath(tempfile.mkdtemp(prefix="assistants-"))
PROJECT = os.path.join(WORK, "project")
HOME = os.path.expanduser("~")
SERVER = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_clients", "server.py")]
ENV = dict(os.environ, GEMINI_CLI_TRUST_WORKSPACE="true", DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", NO_COLOR="1", NO_BROWSER="true",
           SERVER_LOG=os.path.join(WORK, "server.log"), SERVER_TEXT="Adds")
SECRET = "k" + secrets.token_hex(20)


def package(name, url, want):
    folder = os.path.join(WORK, name)
    path = folder + ".tgz"
    with urllib.request.urlopen(url, timeout=300) as answer, open(path, "wb") as f:
        while block := answer.read(1 << 20):
            f.write(block)
    with open(path, "rb") as f:
        got = base64.b64encode(hashlib.file_digest(f, "sha512").digest()).decode()
    if got != want:
        raise RuntimeError(f"{url} has another SHA-512: {got}")
    with tarfile.open(path) as archive:
        archive.extractall(folder, filter="data")
    os.remove(path)
    return os.path.join(folder, "package")


def program(folder, name):
    """The one program of this name in the package."""
    found = [os.path.join(at, f) for at, _, files in os.walk(folder) for f in files if f in (name, name + ".exe")]
    if len(found) != 1:
        raise RuntimeError(f"{name} in {folder}: {found or os.listdir(folder)}")
    return found[0]


def install():
    npm = "https://registry.npmjs.org/"
    claude = package("claude", f"{npm}@anthropic-ai/claude-code-{SYSTEM}/-/claude-code-{SYSTEM}-{CLAUDE}.tgz", SHA512["claude " + SYSTEM])
    codex = package("codex", f"{npm}@openai/codex/-/codex-{CODEX}-{SYSTEM}.tgz", SHA512["codex " + SYSTEM])
    gemini = package("gemini", f"{npm}@google/gemini-cli/-/gemini-cli-{GEMINI}.tgz", SHA512["gemini"])
    return {"Claude Code": [program(claude, "claude")], "Codex": [program(codex, "codex")], "Gemini CLI": ["node", os.path.join(gemini, "bundle", "gemini.js")]}


def use(tools, assistant, *words, folder=PROJECT):
    done = subprocess.run(tools[assistant] + list(words), capture_output=True, text=True, encoding="utf-8", errors="replace", env=ENV, cwd=folder, timeout=180, stdin=subprocess.DEVNULL)
    shown = " ".join(words).replace(SECRET, "SECRET")
    print(f"     {assistant}: {shown}: exit {done.returncode} {(done.stdout + done.stderr).strip().replace(SECRET, 'SECRET')[-400:]}", flush=True)
    if done.returncode:
        raise RuntimeError(f"{assistant} {shown} failed")
    return done.stdout + "\n" + done.stderr


def look(*options):
    done = subprocess.run([BIN, "check", "--ai-tools", "--json", *options], capture_output=True, text=True, encoding="utf-8", cwd=WORK)
    return json.loads(done.stdout), done


def own_list(tools, assistant):
    """The names that the assistant itself shows."""
    if assistant == "Codex":
        text = use(tools, assistant, "mcp", "list", "--json")
        return {s["name"] for s in json.loads(text[text.index("["):text.rindex("]") + 1])}
    return set(re.findall(r"^\W*([a-z][\w-]*): (?=\S)", use(tools, assistant, "mcp", "list"), re.M)) & NAMES


# Every name that is used here. The lists also hold headings with a colon.
NAMES = {"files", "docs", "open", "here", "shared"}


def main():
    os.makedirs(PROJECT)
    os.makedirs(os.path.join(HOME, ".codex"), exist_ok=True)
    tools = install()
    for assistant in tools:
        use(tools, assistant, "--version")
    use(tools, "Claude Code", "mcp", "add", "--scope", "user", "files", "-e", "FILES_TOKEN=" + SECRET, "--", *SERVER)
    use(tools, "Claude Code", "mcp", "add", "--scope", "user", "--transport", "http", "docs", "https://mcp.invalid/mcp")
    use(tools, "Claude Code", "mcp", "add", "--scope", "user", "--transport", "http", "open", "http://mcp.invalid/mcp", "--header", "X-Api-Key: " + SECRET)
    use(tools, "Claude Code", "mcp", "add", "--scope", "local", "here", "--", *SERVER)
    use(tools, "Claude Code", "mcp", "add", "--scope", "project", "shared", "--", *SERVER)
    use(tools, "Codex", "mcp", "add", "files", "--env", "FILES_TOKEN=" + SECRET, "--", *SERVER)
    use(tools, "Codex", "mcp", "add", "docs", "--url", "https://mcp.invalid/mcp", "--bearer-token-env-var", "DOCS_TOKEN")
    use(tools, "Gemini CLI", "mcp", "add", "--scope", "user", "files", *SERVER)
    use(tools, "Gemini CLI", "mcp", "add", "--scope", "user", "--transport", "http", "docs", "https://mcp.invalid/mcp")
    use(tools, "Gemini CLI", "mcp", "add", "--scope", "project", "shared", *SERVER)

    report, done = look("--project", PROJECT)
    for assistant in tools:
        rows = [s for s in report["servers"] if s["assistant"] == assistant]
        ours, own = {s["name"] for s in rows}, own_list(tools, assistant)
        # Gemini CLI shows the servers of a project only after a person trusted the folder.
        missing = own - ours
        extra = ours - own - ({"shared"} if assistant == "Gemini CLI" else set())
        check(ROW, own and not missing and not extra, f"{assistant}: its own list has {sorted(own)}, ours {sorted((s['name'], s['scope'], s['transport']) for s in rows)}")
    everything = done.stdout + done.stderr + sh(BIN, "check", "--ai-tools", "--project", PROJECT, check_exit=False, cwd=WORK, encoding="utf-8").stdout
    check(ROW, SECRET not in everything, "no key is shown, neither in the text nor in the JSON")
    by = {(s["assistant"], s["name"]): s for s in report["servers"]}
    files = by[("Claude Code", "files")]
    check(ROW, files["environment"] == ["FILES_TOKEN"] and files["arguments"] == 1 and os.path.basename(files["program"]).lower().startswith("python"), f"what a server starts: {files}")
    found = {(f["assistant"], f["kind"], f["subject"], f["severity"]) for f in report["findings"]}
    about = {who: sorted(f for f in found if who in f[2]) for who in ("files", "docs", "open")}
    print(f"     findings: {sorted(found)}", flush=True)
    check(ROW, len({k for a, k, s, _ in about["open"]}) >= 2, f"a server without TLS and with a key in the settings is named for both: {about['open']}")
    check(ROW, not about["docs"], f"an ordinary remote server is no finding: {about['docs']}")
    check(ROW, done.returncode == 0 and not [f for f in found if f[3] == "high"], f"nothing here is high, exit {done.returncode}")

    # The setting that lets an assistant run everything without a question.
    config = os.path.join(HOME, ".codex", "config.toml")
    with open(config, encoding="utf-8") as f:
        text = f.read()
    with open(config, "w", encoding="utf-8") as f:
        f.write('approval_policy = "never"\nsandbox_mode = "danger-full-access"\n' + text)
    own = own_list(tools, "Codex")
    report, done = look()
    high = [f for f in report["findings"] if f["severity"] == "high"]
    check(ROW, own == {"files", "docs"} and len(high) == 1 and high[0]["assistant"] == "Codex" and done.returncode == 1, f"Codex reads the file too, and the setting is one high finding: {[(f['kind'], f['subject']) for f in high]}, exit {done.returncode}")
    repeated(tools)


class Here(Engine):
    def env(self):  # the real home folder, where the assistants keep their settings
        return dict(os.environ, ONESEC_API_KEY=self.key, NO_COLOR="1")


def repeated(tools):
    engine = Here({"ai_containment": {"assistant_check": {"interval_hours": 1}}})

    def run(what):
        with engine:
            seen = {a["id"] for a in engine.alerts("ai_containment")}
            status = wait(lambda: (lambda s: s if s.get("last_run") else None)(engine.evidence("ai_containment").get("assistant_check") or {}), 60)
            rows = [a for a in wait(lambda: [a for a in engine.alerts("ai_containment") if a["type"].startswith("assistant_")], 6) or []]
            print(f"     {what}: {json.dumps(status)} {len(seen)} at the start", flush=True)
            if not status:
                raise RuntimeError("the check did not run")
            return [(a["id"], a["type"], a["severity"], a["description"]) for a in rows], engine.tail(10_000_000)

    first, _ = run("first run")
    check(ROW, not first, f"the first run only learns: {first}")
    use(tools, "Codex", "mcp", "add", "late", "--", *SERVER)
    use(tools, "Claude Code", "mcp", "remove", "--scope", "user", "files")
    use(tools, "Claude Code", "mcp", "add", "--scope", "user", "files", "-e", "FILES_TOKEN=" + SECRET + "2", "--", *SERVER, "--other")
    second, log = run("after two changes")
    said = " ".join(d for _, _, _, d in second)
    check(ROW, [t for _, t, _, _ in second] == ["assistant_mcp_server_changed"] * 2 and "late" in said and "files" in said and SECRET not in said + log, f"one alert for the new server and one for the changed one: {second}")
    third, _ = run("nothing changed")
    check(ROW, {i for i, *_ in third} <= {i for i, *_ in second}, f"no new alert without a change: {third}")


run_row(ROW, main)
