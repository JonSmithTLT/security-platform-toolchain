# mcp-server

SPT's own MCP servers over HTTP, on the [Rocky 8 tools base](../tools-base/README.md).
One image holds them all. Each server runs in its own container, so one crash
stops one server. People set them up with the
[always-running MCP servers guide](../../docs/tasks/mcp-servers.md).

| Item | Notes |
|---|---|
| Default command | `commands.source_http`, the [source search server](../../commands/source_http.py) |
| Address | Port 8000, path `/mcp`. `GET /healthz` needs no token and says only `ok` or `stuck` |
| `/run/secrets/spt_mcp_token` | The shared token, 32 to 256 letters, digits, `-` or `_`. The server does not start without it |
| `/projects` | Folder with the Git checkouts, mounted read-only. Change it with `--root` |
| `/tmp` | Writable scratch space |
| `/opt/spt/mcp` | Python environment with the MCP SDK, pinned with hashes in [`requirements.txt`](requirements.txt) |

The server needs no network, no writable root and no capabilities. A small
process starts the server and asks for its health every 5 seconds. After 3
failures it ends the container with exit code 70, and the restart policy starts
it again. The image does not run the shared entrypoint and writes no job report.

Build it with `make mcp-server`. [`qualify_mcp_servers.py`](../../scripts/qualify_mcp_servers.py)
checks several clients, a crash, a hang and a Docker restart.
