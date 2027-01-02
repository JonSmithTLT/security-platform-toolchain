#!/usr/bin/env python3
"""Read the content identity of one trusted Linux amd64 docker-archive on stdin."""

import hashlib
import json
import re
import sys
import tarfile


MAX_JSON = 4 * 1024 * 1024
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CONFIG = re.compile(r"(?:blobs/sha256/([0-9a-f]{64})|([0-9a-f]{64})\.json)")


def identity(stream):
    """Match the manifest to its exact config bytes, including ordered layer digests."""
    manifest, configs = None, {}
    with tarfile.open(fileobj=stream, mode="r|", bufsize=256 * 1024) as archive:
        for member in archive:
            path = member.name.removeprefix("./")
            is_config = CONFIG.fullmatch(path)
            if path != "manifest.json" and not is_config:
                continue
            if not member.isfile() or member.size > MAX_JSON:
                continue
            raw = archive.extractfile(member).read()
            if path == "manifest.json":
                if manifest is not None:
                    raise ValueError
                manifest, = json.loads(raw)
                continue
            # OCI archives also store layer blobs here. Retain only small
            # summaries of JSON configs, regardless of archive member order.
            if path in configs:
                raise ValueError
            digest = hashlib.sha256(raw).hexdigest()
            if digest not in is_config.groups():
                raise ValueError
            try:
                doc = json.loads(raw)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(doc, dict) or "rootfs" not in doc:
                continue
            layers = doc["rootfs"]["diff_ids"]
            if (doc.get("os") == "linux" and doc.get("architecture") == "amd64"
                    and doc["rootfs"].get("type") == "layers"
                    and isinstance(layers, list) and layers and all(DIGEST.fullmatch(item) for item in layers)):
                configs[path] = ("sha256:" + digest, len(layers))

    # Drain the final tar padding so the sending engine can finish normally.
    while stream.read(256 * 1024):
        pass
    config_id, count = configs[manifest["Config"].removeprefix("./")]
    if not isinstance(manifest["Layers"], list) or len(manifest["Layers"]) != count:
        raise ValueError
    return config_id


# This file travels alone, without command_help.py.
HELP = f"""\
usage: python3.12 {sys.argv[0]} < IMAGE.tar

Prints the ID of a saved image, so that two machines can compare it. Docker is not needed.

Most often
  python3.12 {sys.argv[0]} < my-image.tar    after: docker save -o my-image.tar MY_IMAGE

Guide: docs/tasks/frontend-delivery.md in SPT's folder
Next:  Compare the line with the one from the other machine.
"""


if __name__ == "__main__":
    if sys.argv[1:] or sys.stdin.isatty():
        asked = {"-h", "--help"} & set(sys.argv[1:])
        wrong = f"{sys.argv[0]} takes the image on standard input, not {sys.argv[1]}.\n" if sys.argv[1:] and not asked else ""
        print(f"{wrong}{HELP}", end="", file=sys.stdout if asked else sys.stderr)
        sys.exit(0 if asked else 2)
    try:
        print(identity(sys.stdin.buffer))
    except (KeyError, AttributeError, ValueError, TypeError, OSError, EOFError, tarfile.TarError):
        sys.exit("Expected one Linux amd64 docker-archive with a matching content-addressed image config.")
