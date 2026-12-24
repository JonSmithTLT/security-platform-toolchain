# search

SPT's search servers for agents, on the [Rocky 8 tools base](../tools-base/README.md).
[Its page](../../docs/images/search.md) starts it with one command. One image holds them all. Each server runs in its own container, so one crash
stops one server. People set them up with the
[always-running MCP servers guide](../../docs/tasks/mcp-servers.md).

| Item | Notes |
|---|---|
| Default command | The [source search server](../../commands/source_http.py). `commands.search_http` is the [program search server](../../commands/search_http.py) |
| Address | Port 8000, path `/mcp`. `GET /healthz` needs no token and says only `ok` or `stuck` |
| `/run/secrets/spt_mcp_token` | The shared token, 32 to 256 letters, digits, `-` or `_`. The server does not start without it |
| `/projects` | Folder with the Git checkouts, mounted read-only. Change it with `--root` |
| `/exports`, `/index` | For program search: finished Ghidra exports, mounted read-only, and a writable folder for the index |
| `/tmp` | Writable scratch space |
| `/opt/spt/python` | Python 3.12 environment with the [core-python packages](../../requirements/py312/core-python.lock), the MCP SDK included |

The server needs no network of its own, no writable root and no capabilities.
A small process starts the server and asks for its health every 5 seconds.
After 3 failures it ends the container with exit code 70, and the restart
policy starts it again.

## Build

```bash
make search
```

This fetches the wheels once into `data-bundles/sources/python-wheels/search`.
The build itself installs them without a network and refuses any wheel that
[the checksum list](../../requirements/py312-wheels.sha256) does not name. If
the list changed, delete that folder and build again.

Without internet, give the build a folder with the same wheels, such as
`profile/wheels` of a delivered [`runtime-wheels` component](../../docs/tasks/wheel-components.md):

```bash
make search SEARCH_WHEELS=/path/to/profile/wheels
```

[`qualify_mcp_servers.py`](../../scripts/qualify_mcp_servers.py) checks every
tool with every argument, several clients, a crash, a hang and a Docker restart.
