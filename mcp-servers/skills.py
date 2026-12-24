"""Install SPT's skills and agents for one user, in the folders that Claude Code and Codex read.

The files in skills/ and agents/ are the only source. Codex takes agents as TOML, which is made from the same file."""

import hashlib
import json
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def agent(path):
    """Return the name, the description and the instructions of an agent file."""
    _, head, body = path.read_text(encoding="utf-8").split("---\n", 2)
    fields = dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)
    return fields["name"], fields["description"], body.strip() + "\n"


def toml(path):
    # A JSON string is also a TOML string, except for DEL, which these files do not have.
    keys = ("name", "description", "developer_instructions")
    return "".join(f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in zip(keys, agent(path)))


def wanted(client):
    """Every file for one client, as {path: bytes}."""
    if client == "claude":
        base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        skills = base / "skills"
        files = {base / "agents" / path.name: path.read_bytes() for path in sorted((ROOT / "agents").glob("*.md"))}
    else:
        base = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
        # Codex reads skills from here, also when CODEX_HOME names another folder.
        skills = Path.home() / ".agents" / "skills"
        files = {base / "agents" / f"{path.stem}.toml": toml(path).encode() for path in sorted((ROOT / "agents").glob("*.md"))}
    for path in sorted((ROOT / "skills").rglob("*")):
        if path.is_file():
            files[skills / path.relative_to(ROOT / "skills")] = path.read_bytes()
    return files


def digest(data):
    return hashlib.sha256(data).hexdigest()


def install(home, client):
    """Write the files and return those that were left alone, because somebody else wrote or changed them.

    The settings folder keeps what was installed. So a later setup updates its own files, removes those that SPT
    no longer has, and never touches a file of yours."""
    record = home / f"installed-{client}.json"
    before = json.loads(record.read_text(encoding="utf-8")) if record.exists() else {}
    files, now, kept = wanted(client), {}, []
    for path, data in files.items():
        if os.path.lexists(path):
            current = digest(path.read_bytes()) if path.is_file() else None
            if current not in (digest(data), before.get(str(path))):
                kept.append(path)
                continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        now[str(path)] = digest(data)
    for name, old in before.items():
        path = Path(name)
        if path not in files and path.is_file() and digest(path.read_bytes()) == old:
            path.unlink()
    record.write_text(json.dumps(now, indent=1) + "\n", encoding="utf-8")
    return kept
