"""Claude Code and Codex, as far as the setup of the servers uses them. They write the same files as the real ones."""

import sys

CLAUDE = f"""#!{sys.executable}
import json, os, pathlib, sys
folder = os.environ.get("CLAUDE_CONFIG_DIR")
path = pathlib.Path(folder or os.environ["HOME"]) / ".claude.json"
path.parent.mkdir(parents=True, exist_ok=True)
data = json.loads(path.read_text()) if path.exists() else {{}}
servers, action = data.setdefault("mcpServers", {{}}), sys.argv[2]
name, value = (sys.argv[-1], None) if action == "remove" else sys.argv[-2:]
if (name in servers) != (action == "remove"): sys.exit("There is one, or none: " + name)
if action == "remove": del servers[name]
else: servers[name] = json.loads(value) if action == "add-json" else {{"type": "http", "url": value}}
path.write_text(json.dumps(data))
print(f"Changed {{name}}")
if action != "add-json": print(f"File modified: {{path}}")
"""
CODEX = f"""#!{sys.executable}
import json, os, pathlib, sys, tomllib
folder = pathlib.Path(os.environ.get("CODEX_HOME") or os.environ["HOME"] + "/.codex")
if sys.argv[1] == "doctor": print(json.dumps({{"checks": {{"details": {{"CODEX_HOME": f"{{folder}} (dir)"}}}}}}, indent=2))
else: print(json.dumps(tomllib.loads((folder / "config.toml").read_text())))
"""
