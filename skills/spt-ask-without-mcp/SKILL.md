---
name: spt-ask-without-mcp
description: Ask SPT about source code, programs in Ghidra, and documents from the shell when its MCP tools (spt-source, spt-ghidra, spt-search) are not in this session, fail to connect, or say "authentication required". Also use when a question needs those tools and none is listed. The servers often still run then. Skip when the tools work.
---

# Ask SPT without an MCP connection

Do not look for a token, and do not edit the settings of a client. One program knows the port and the token:

```bash
python3.12 ~/.config/spt-mcp/connect.py spt-source tools
python3.12 ~/.config/spt-mcp/connect.py spt-source tools search_source
python3.12 ~/.config/spt-mcp/connect.py spt-source list_repositories
python3.12 ~/.config/spt-mcp/connect.py spt-source search_source '{"repository": "NAME", "query": "WORDS"}'
```

The first line prints the names of the tools, and the second what one of them takes. The others ask one and print the same answer as
over MCP. The argument is one JSON object. Put it in single quotes.

| Server | For | Begin with |
|---|---|---|
| `spt-source` | C fields, conditions, calls, history and text in Git repositories | `list_repositories` |
| `spt-search` | Exported programs, repositories and documents together | `collection_status` |
| `spt-ghidra` | Saved programs on a Ghidra Server | `repositories` |

- `STILL_WORKING`, `TRACE_NOT_READY` or `BUSY`: make the same call again. The work goes on meanwhile.
- `spt-ghidra` keeps an opened program between calls. Other shells share it, so close only what you opened.
- The other SPT skills work this way too: where they name a tool, call it with this program.

If the program is missing, or says that a server is not connected, run `docker ps --filter label=spt.token-id`. The label
`com.docker.compose.project.working_dir` of a server that runs names its folder, and `connect.py` is there. Without Docker, or
without a server, tell the person and use `rg` and `git`.

At the end, tell the person that the connection of this client is broken, and that this command names the
repair: `python3.12 "$(cat ~/.config/spt-mcp/program)/status.py"`. If you
found another folder, take its `program`.
