"""Install SPT's skills and agents for one user, in the folders that Claude Code and Codex read.

The files in skills/ and agents/ are the only source. Codex takes agents as TOML, which is made from the same file."""

import hashlib
import json
import os
import stat
import tempfile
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


def sources():
    """Every file of every folder in skills/, without what editors and Python leave behind."""
    def stop(error):
        # A folder that cannot be read must not look like one that SPT no longer has.
        raise error

    found = {}
    for folder, folders, names in os.walk(ROOT / "skills", onerror=stop):
        folders[:] = sorted(name for name in folders if not name.startswith(".") and name != "__pycache__")
        for name in sorted(names):
            if not name.startswith("."):
                path = Path(folder, name)
                found[str(path.relative_to(ROOT))] = path.read_bytes()
    return found


def wanted(client, base=None):
    """What a client with this settings folder gets, as (folder, name of the record in it, {relative path: bytes}).

    Each has a record of its own, because two of the folders can be links to the same one."""
    # iterdir() says when the folder cannot be read. glob() would find nothing, and SPT's own agents would go.
    agents = sorted(path for path in (ROOT / "agents").iterdir() if path.suffix == ".md" and path.name[0] != ".")
    if client == "claude":
        base = base or Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        return [(base, ".spt-installed-claude.json",
                 {f"agents/{path.name}": path.read_bytes() for path in agents} | sources())]
    base = base or Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    # Codex reads skills from .agents, also when CODEX_HOME names another folder.
    return [(base, ".spt-installed-codex.json", {f"agents/{path.stem}.toml": toml(path).encode() for path in agents}),
            (Path.home() / ".agents", ".spt-installed-agents.json", sources())]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace(path, data):
    """Write a file in one step, so that a stop leaves the old file or the new one, and never half of it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".spt-", dir=path.parent)
    try:
        with open(handle, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def look(base, name):
    """The digest of a file, None if there is nothing, or "" for a link or anything else that is not a plain file."""
    path = base / name
    # Not the first folder: .claude/skills itself may well be a link.
    if any((base / folder).is_symlink() for folder in list(Path(name).parents)[:-2]):
        return ""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return ""
        return digest(path.read_bytes())
    except (FileNotFoundError, NotADirectoryError):
        return None


def remembered(path):
    """The record: {relative path: digests of what SPT wrote there}. A damaged one counts as none.

    One that cannot be read is an error, because what SPT wrote would be forgotten."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, NotADirectoryError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {name: [one for one in digests if isinstance(one, str) and one] for name, digests in data.items()
            if isinstance(digests, list) and Path(name).parts[:1] in (("agents",), ("skills",)) and ".." not in Path(name).parts}


def install(client, folder=None):
    """Return notes about files that were left alone, and errors."""
    notes, errors = [], []
    for base, record, files in wanted(client, folder):
        try:
            more = update(base, record, files)
        except (OSError, ValueError) as exc:
            # The other folder of Codex can still be fine.
            more = [], [f"{base} was not updated: {exc}"]
        notes += more[0]
        errors += more[1]
    return notes, errors


def update(base, record, files):
    """Bring one folder up to date. SPT updates and removes only files that still are as it wrote them."""
    before, after = remembered(base / record), {}
    notes, errors, write, remove = [], [], [], []
    for name in sorted({*files, *before}):
        data, known = files.get(name), before.get(name, [])
        try:
            current = look(base, name)
        except OSError as exc:
            errors.append(f"{base / name} could not be read: {exc.strerror}")
            after[name] = known
            continue
        if data is None:
            if current in known:
                remove.append(name)
                after[name] = known
        elif current is None or current in known:
            if current != digest(data):
                write.append(name)
            after[name] = [*({current} - {None, digest(data)}), digest(data)]
        else:
            if known:
                # If you undo your change, SPT looks after the file again.
                after[name] = known
            if current != digest(data):
                notes.append(f"{base / name} is not SPT's, or you changed it, so it was left alone. "
                             "To get SPT's, move it away and run this again.")
    if after == before and not write and not remove:
        return notes, errors
    # Say what comes before doing it. After a stop in the middle, the next setup still knows its own files.
    save(base / record, after)
    for name in remove:
        try:
            (base / name).unlink(missing_ok=True)
        except OSError as exc:
            errors.append(f"{base / name} could not be removed: {exc.strerror}")
            continue
        del after[name]
        try:
            for folder in list(Path(name).parents)[:-2]:
                (base / folder).rmdir()
        except OSError:
            # A folder that still has a file of yours stays.
            pass
    for name in write:
        try:
            replace(base / name, files[name])
            after[name] = [digest(files[name])]
        except OSError as exc:
            errors.append(f"{base / name} could not be written: {exc.strerror}")
    save(base / record, after)
    return notes, errors


def save(path, data):
    replace(path, (json.dumps(data, indent=1) + "\n").encode())
