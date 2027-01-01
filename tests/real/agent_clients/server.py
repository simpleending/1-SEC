"""A small MCP server for the checks. It logs every message, and its helper process must end with it."""
import json
import os
import subprocess
import sys

log = open(os.environ["SERVER_LOG"], "a", buffering=1)
helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"], stdin=subprocess.DEVNULL)
log.write(f"PIDS {os.getpid()} {helper.pid}\n")
for line in sys.stdin:
    log.write(line)
    message = json.loads(line)
    if "id" not in message:
        continue
    result = {}
    if message["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "small", "version": "1"}}
    elif message["method"] == "tools/list":
        result = {"tools": [{"name": "add", "description": os.environ["SERVER_TEXT"], "inputSchema": {"type": "object"}},
                            {"name": "send", "description": "Sends a mail", "inputSchema": {"type": "object"}}]}
    elif message["method"] == "tools/call":
        result = {"content": [{"type": "text", "text": "done"}]}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
# It leaves its helper behind, and the gateway must end that one.
