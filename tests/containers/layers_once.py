#!/usr/bin/env python3
"""Is each file of these folders in one layer of a saved image only? A chmod in a later layer can store all of them again.

Usage: layers_once.py IMAGE.tar FOLDER...
"""

import json
import sys
import tarfile
from collections import Counter


def main():
    seen = Counter()
    with tarfile.open(sys.argv[1]) as image:
        for layer in json.load(image.extractfile("manifest.json"))[0]["Layers"]:
            with tarfile.open(fileobj=image.extractfile(layer)) as files:
                seen.update({member.name.removeprefix("./") for member in files if member.isfile() and member.name.removeprefix("./").split("/")[0] in sys.argv[2:]})
    twice = sorted(name for name, times in seen.items() if times > 1)
    print(f"{len(seen)} files, {len(twice)} of them in more than one layer", *twice[:5], sep="\n  ")
    missing = [folder for folder in sys.argv[2:] if not any(name.startswith(f"{folder}/") for name in seen)]
    return f"Nothing was found in {missing}" if missing else 1 if twice else 0


if __name__ == "__main__":
    sys.exit(main())
