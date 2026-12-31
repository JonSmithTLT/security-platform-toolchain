# mcp-servers

Three servers that let an agent, such as Claude Code or Codex, search your
code, Ghidra exports and documents. Docker keeps them running. To set them up,
follow [the guide](../docs/tasks/mcp-servers.md). Do not start `compose.yml`
yourself: it needs what `setup.py` prepares.

| File | What it does |
|---|---|
| `setup.py` | Makes the token, starts the servers and tells Claude Code and Codex about them |
| `ghidra_login.py` | Asks for the login of a Ghidra Server, checks it and keeps it in Docker's own storage |
| `connect.py` | What a client starts: it passes questions on to a server, or says why that fails. The setup copies it beside the token |
| `live.py` | Finds the setup whose servers run, and tries the entry of a client |
| `clients.py` | Finds the Claude Code and Codex that you start, also behind a wrapper, and where they keep their settings |
| `spt_folder.py` | Says where [SPT's folder](../docs/images/README.md#where-your-files-go) is, and links the folders of an earlier version into it |
| `status.py` | Shows [what the servers are doing](../docs/tasks/server-status.md) and whether they are well |
| `compose.yml` | The servers, for Docker Compose |
| `person.py` | What the setup and the login say in a terminal: signs, colors and which server they wait for |
| `skills.py` | Copies [`skills/`](../skills/) and [`agents/`](../agents/) to where Claude Code and Codex read them |

The programs themselves are in [`commands/`](../commands/README.md).
