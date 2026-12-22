"""Ask the reader about a local project, and print the replies as one JSON list.

Run this inside the reader image, which has the MCP SDK. The project is
mounted at /project. The one argument is a JSON list of calls, each a tool
and its arguments. The text HANDLE stands for the program that was opened.
CI compares the replies with what other programs say about the same file.
"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


READER = StdioServerParameters(
    command=sys.executable, env=dict(os.environ),
    args=["-m", "commands.ghidra_reader", "mcp", "--research", "--local-project", "/project"])


async def ask(calls):
    replies, handle = [], None
    async with asyncio.timeout(100), stdio_client(READER) as (source, target):
        async with ClientSession(source, target) as client:
            await client.initialize()
            for tool, arguments in calls:
                if handle is not None:
                    arguments = json.loads(json.dumps(arguments).replace("HANDLE", handle))
                result = await client.call_tool(tool, arguments=arguments)
                # The answer for a tool that does not exist is only a text.
                reply = result.structuredContent or {"tool": tool, "status": "error", "error": result.content[0].text}
                if tool == "open_program" and reply["status"] == "ok":
                    handle = reply["records"][0]["program_id"]
                replies.append(reply)
    return replies


if __name__ == "__main__":
    print(json.dumps(asyncio.run(ask(json.loads(sys.argv[1])))))
