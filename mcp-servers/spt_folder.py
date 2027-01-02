"""The one folder where SPT keeps what it makes on this machine: exports, documents, results, settings and examples.

A person names a place once, and SPT makes `spt-data` there. NOTE has its path as one line, so that the commands of the
guides can read it. A link in the home folder would not do: Docker opens folders as root, and a home folder on a network
drive can refuse root. Folders of an earlier setup stay where they are, and get a link in here.
"""

import json
from pathlib import Path

NAME = "spt-data"
NOTE = Path.home() / ".config/spt/folder"
SAVED = Path.home() / ".config/spt/setup.json"
# What earlier versions put next to where this folder is now.
EARLIER = {"exports": "spt-exports", "documents": "spt-documents", "grype-db": "grype-db",
           "vulnerability-data": "spt-pack/vulnerability-data"}


# The layout of the folder. A version that changes it so that an older SPT would do harm raises the number.
LAYOUT = 1
MARK = ".spt-folder.json"


def layout(folder):
    """The number of the folder's layout. SPT 1.0 knows no such file."""
    try:
        return int(json.loads((folder / MARK).read_text(encoding="utf-8"))["layout"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def newer(folder):
    """Why this SPT must not use the folder, or None. A later version can have changed what is where."""
    if layout(folder) > LAYOUT:
        return (f"{folder} was changed by a newer SPT, and this one could damage it. Use the newer SPT, or name another place with "
                "--work.")
    return None


def inside(place):
    """The folder in a place that a person named. It can be the folder itself."""
    return place if place.name == NAME else place / NAME


def recorded():
    """The folder that was named before, or None."""
    try:
        line = NOTE.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return Path(line) if line.startswith("/") else None


def current():
    """The folder to use: the recorded one, one next to the files of an earlier setup, or one in the home folder."""
    if folder := recorded():
        return folder
    try:
        place = json.loads(SAVED.read_text(encoding="utf-8"))["work"]
    except (OSError, ValueError, KeyError, TypeError):
        place = Path.home()
    return inside(Path(place))


def record(folder):
    if folder.is_dir() and layout(folder) < LAYOUT:
        (folder / MARK).write_text(json.dumps({"layout": LAYOUT}) + "\n", encoding="utf-8")
    if recorded() != folder:
        NOTE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        new = NOTE.with_name(f"{NOTE.name}.new")
        new.write_text(f"{folder}\n", encoding="utf-8")
        new.replace(NOTE)   # In one step, for a setup that is killed.


def part(folder, name):
    """Where a part of the folder is: in it, or still where an earlier version made it."""
    own, before = folder / name, folder.parent / EARLIER[name]
    return before if before.is_dir() and not own.exists() else own


def point(folder, name, target):
    """Let a part of the folder lead to where it really is. Return False if it has files of its own, which stay."""
    own = folder / name
    if own.is_dir() and own.resolve() == target.resolve():
        return True
    folder.mkdir(parents=True, exist_ok=True)
    if own.is_symlink():
        own.unlink()
    elif own.is_dir():
        try:
            own.rmdir()
        except OSError:
            return False
    elif own.exists():
        return False
    own.symlink_to(target)
    return True


def adopt(folder):
    """Give each part that an earlier version made a link in the folder."""
    for name in EARLIER:
        if (found := part(folder, name)) != folder / name:
            point(folder, name, found)
