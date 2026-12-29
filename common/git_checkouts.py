"""Find the Git checkouts below a folder for the commands on the host. The servers have commands/source_http.py for it."""

import contextlib
import os
from pathlib import Path


# As in commands/source_http.py, such as PROJECT/BRANCH/CHECKOUT.
DEPTH = 4
MOST = 500


def find(folder):
    """Yield (name, folder) of each checkout, the nearest first. What cannot be read is passed over."""
    level = [("", Path(folder))]
    for depth in range(DEPTH):
        below = []
        for start, place in level[:MOST]:
            with contextlib.suppress(OSError):
                for entry in sorted(os.scandir(place), key=lambda entry: entry.name):
                    # Unlike exists(), lexists() takes a folder that can't be read, such as lost+found.
                    if (entry.is_symlink() or entry.is_dir()) and not (depth and entry.name.startswith(".")):
                        if os.path.lexists(Path(entry.path) / ".git"):
                            yield start + entry.name, Path(entry.path)
                        elif not entry.is_symlink() and not entry.name.startswith("."):
                            below.append((f"{start}{entry.name}/", Path(entry.path)))
        level = below
