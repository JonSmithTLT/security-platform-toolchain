"""Install SPT's skills and agents for one user, in the folders that Claude Code and Codex read.

The files in skills/ and agents/ are the only source. Codex takes agents as TOML, which is made from the same file."""

import hashlib
import json
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
RECORD = ".spt-installed.json"


def agent(path):
    """Return the name, the description and the instructions of an agent file."""
    _, head, body = path.read_text(encoding="utf-8").split("---\n", 2)
    fields = dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)
    return fields["name"], fields["description"], body.strip() + "\n"


def toml(path):
    # A JSON string is also a TOML string, except for DEL, which these files do not have.
    keys = ("name", "description", "developer_instructions")
    return "".join(f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in zip(keys, agent(path)))


def sources():
    """Every file of every folder in skills/, without what editors and Python leave behind."""
    for path in sorted((ROOT / "skills").rglob("*")):
        parts = path.relative_to(ROOT / "skills").parts
        if path.is_file() and not any(part.startswith(".") or part == "__pycache__" for part in parts):
            yield Path("skills", *parts), path.read_bytes()


def wanted(client):
    """What a client gets, as {folder: {relative path: bytes}}."""
    agents = sorted((ROOT / "agents").glob("*.md"))
    if client == "claude":
        base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        return {base: {Path("agents", path.name): path.read_bytes() for path in agents} | dict(sources())}
    base = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    # Codex reads skills from .agents, also when CODEX_HOME names another folder.
    return {base: {Path("agents", f"{path.stem}.toml"): toml(path).encode() for path in agents},
            Path.home() / ".agents": dict(sources())}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace(path, data):
    """Write a file in one step, so that a stop leaves the old file or the new one, and never half of it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.spt-new")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def install(client):
    """Write the files and return a message for each one that could not be written or was left alone."""
    return [message for base, files in wanted(client).items() for message in update(base, files)]


def update(base, files):
    """Bring one folder up to date. RECORD in it has the digests of what SPT wrote there.

    So SPT updates and removes only its own files, and never touches one that you wrote or changed."""
    record = base / RECORD
    try:
        before = {name: list(digests) for name, digests in json.loads(record.read_text(encoding="utf-8")).items()}
    except (OSError, ValueError, AttributeError, TypeError):
        before = {}
    problems, write, remove = [], {}, []
    after = {}
    for name in sorted({*map(str, files), *before}):
        path, data, known = base / name, files.get(Path(name)), before.get(name, [])
        try:
            there = os.path.lexists(path)
            current = digest(path.read_bytes()) if path.is_file() and not path.is_symlink() else None
        except OSError as exc:
            problems.append(f"{path} could not be read: {exc.strerror}")
            after[name] = known
            continue
        if data is None:
            if current in known:
                remove.append(name)
                after[name] = known
        elif there and current not in known:
            if current != digest(data):
                problems.append(f"{path} is not SPT's, or you changed it, so it was left alone.")
        else:
            write[name] = data
            after[name] = [*({current} - {None, digest(data)}), digest(data)]
    if not write and not remove:
        return problems
    # Say what comes before writing it. After a stop in the middle, the next setup still knows its own files.
    replace(record, (json.dumps(after, indent=1) + "\n").encode())
    for name, data in write.items():
        try:
            replace(base / name, data)
            after[name] = [digest(data)]
        except OSError as exc:
            problems.append(f"{base / name} could not be written: {exc.strerror}")
    for name in remove:
        try:
            (base / name).unlink()
            del after[name]
            for folder in list(Path(name).parents)[:-2]:
                (base / folder).rmdir()
        except OSError:
            # A folder that still has a file of yours stays.
            pass
    replace(record, (json.dumps(after, indent=1) + "\n").encode())
    return problems
