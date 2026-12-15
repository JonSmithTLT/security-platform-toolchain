"""Guard the two additional extension installs on the GitNexus 1.6.3 read path."""

import sys
from pathlib import Path


INSTALL = "await available[0].query('INSTALL VECTOR');"
GUARD = "if (process.env.GITNEXUS_OFFLINE !== '1' && process.env.SPT_OFFLINE !== '1')"
GUARDED = f"{GUARD} {{ {INSTALL} }}"


def patch(source):
    # The ordinary and shared-database initializers bypass the CLI adapter.
    # Keep LOAD local and leave both online initialization paths intact.
    if source.count(INSTALL) != 2 or source.upper().count("INSTALL VECTOR") != 2 or GUARD in source:
        raise ValueError("Expected two unpatched vector installs in the GitNexus pool adapter")
    return source.replace(INSTALL, GUARDED)


if __name__ == "__main__":
    target = Path(sys.argv[1])
    target.write_text(patch(target.read_text(encoding="utf-8")), encoding="utf-8")
