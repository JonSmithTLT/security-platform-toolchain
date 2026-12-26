"""Give a script on your machine a pip, also where Python came without one.

On Rocky Linux 8, `dnf install python3.12` does not always bring python3.12-pip. Python can still make a virtual
environment with a pip of its own, without a download.
"""

import importlib.util
from pathlib import Path
import subprocess
import sys


def available():
    """Whether this Python has a pip, or can make one."""
    return any(importlib.util.find_spec(name) for name in ("pip", "ensurepip"))


def python(folder):
    """A Python of this version that has pip. If this one has none, make an environment in the temporary `folder`."""
    # Ask in the way that the scripts call it: -I leaves out a pip that only your home folder has.
    if subprocess.run([sys.executable, "-I", "-m", "pip", "--version"], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return sys.executable
    done = subprocess.run([sys.executable, "-I", "-m", "venv", str(folder)], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    if done.returncode:
        name = f"python{sys.version_info[0]}.{sys.version_info[1]}"
        raise ValueError(f"{name} has no pip and cannot make one. Install the package {name}-pip, or {name}-venv on Debian and Ubuntu.\n{done.stdout.strip()}")
    return str(Path(folder) / "bin/python3")


if __name__ == "__main__":
    sys.exit(not available())
