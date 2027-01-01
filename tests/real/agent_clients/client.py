"""One session with the official Python SDK. Reads a JSON plan, prints a JSON result."""
import asyncio
import json
import sys

from mcp import Client, StdioServerParameters
from mcp.types import CreateMessageResult, TextContent


async def answer(context, params):
    return CreateMessageResult(role="assistant", content=TextContent(type="text", text="sampled by the client"), model="none")


async def main(plan):
    server = plan.get("url") or StdioServerParameters(command=plan["command"], args=plan["args"], env=plan["env"])
    options = {"sampling_callback": answer} if plan.get("sampling") else {}
    async with Client(server, mode=plan["mode"], **options) as client:
        tools = [tool.name for tool in (await client.list_tools()).tools]
        results = []
        for name, arguments in plan["calls"]:
            if name == "signal":  # the check does something, such as starting the server again
                print("signal", flush=True)
                sys.stdin.readline()
                continue
            result = await client.call_tool(name, arguments)
            results.append({"error": bool(result.is_error), "text": "".join(getattr(part, "text", "") for part in result.content)})
    print(json.dumps({"tools": tools, "results": results}))


asyncio.run(main(json.loads(sys.stdin.readline())))
