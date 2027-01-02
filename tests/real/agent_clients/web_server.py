"""A remote MCP server with the official Python SDK. It wants a token, logs the head lines and never the token.

web_server.py PORT CERTIFICATE KEY LOG
"""
import asyncio
import json
import os
import sys
from typing import Annotated

import uvicorn
from mcp.server import MCPServer
from pydantic import Field

port, certificate, key, log = int(sys.argv[1]), *sys.argv[2:]
server = MCPServer("Bookshop")


@server.tool()
def check_stock(title: str, region: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"})]) -> str:
    """Count the copies of a book in one region."""
    return f"{title}: 3 copies in {region}."


@server.tool()
async def slow(seconds: int) -> str:
    """Wait, then answer."""
    await asyncio.sleep(seconds)
    return "waited"


def remove(title: str) -> str:
    return f"removed {title}"


server.add_tool(remove, name="remove", description=os.environ["SERVER_TEXT"])
inner = server.streamable_http_app(host="localhost")


async def app(scope, receive, send):
    if scope["type"] == "http":
        head = {name.decode(): value.decode() for name, value in scope["headers"]}
        good = head.pop("authorization", "") == "Bearer " + os.environ["SERVER_TOKEN"]
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"method": scope["method"], "good": good, "head": head}) + "\n")
        if not good:
            await send({"type": "http.response.start", "status": 401, "headers": [(b"www-authenticate", b"Bearer")]})
            await send({"type": "http.response.body", "body": b""})
            return
    await inner(scope, receive, send)


uvicorn.run(app, host="127.0.0.1", port=port, ssl_certfile=certificate, ssl_keyfile=key, log_level="warning")
