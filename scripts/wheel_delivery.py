#!/usr/bin/env -S python3.11 -I -B
"""Pack approved CPython inputs for offline spt init or update on Linux x86-64."""

import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile
from zipfile import BadZipFile


ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from scripts import wheel_profile
from scripts.research_delivery import publish, spt


CHECKSUMS = wheel_profile.CHECKSUMS
GUIDE = "docs/tasks/wheel-components.md"
# The filename is the cache key used by the locked tiktoken for cl100k_base.
VOCAB_FILENAME = "9b5ad71b2ce5302211f9c61530b329a4922fc6a4"
VOCAB_SHA256 = "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7"
COMPONENTS = {
    "runtime": ("runtime-wheels", "Build the Python 3.11 parent from the core lock"),
    "security-research": ("research-wheels", "Install research libraries with system libmagic"),
    "rag": ("rag-wheels", "Install local ranking and the cl100k_base vocabulary"),
}


def prepare(profile, source, target, vocabulary):
    target.mkdir()
    digest = wheel_profile.assemble(profile, source, target / "profile", CHECKSUMS)
    lock = Path("requirements/py311") / f"{wheel_profile.GROUPS[profile]}.lock"
    (target / lock.parent).mkdir(parents=True)
    (target / lock).write_bytes((ROOT / lock).read_bytes().replace(b"\r\n", b"\n"))
    manifest = spt.read(target / "profile/wheel-profile.json", digest)
    spt.require(spt.sha((target / lock).read_bytes()) == manifest["source_lock_sha256"],
                "LOCK_CHANGED", "Restore the source lock before packing.")
    for name in (GUIDE, "LICENSE"):
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        with spt.file(ROOT / name) as stream:
            (target / name).write_bytes(stream.read().replace(b"\r\n", b"\n"))
    if profile == "rag":
        cache = target / "vocabulary"
        cache.mkdir()
        spt.directory(vocabulary.absolute().parent)
        with spt.file(vocabulary) as stream, (cache / VOCAB_FILENAME).open("xb") as output:
            shutil.copyfileobj(stream, output)
        spt.require(spt.sha((cache / VOCAB_FILENAME).read_bytes()) == VOCAB_SHA256,
                    "VOCABULARY", "Supply the approved cl100k_base vocabulary file.")
    return digest


def compose(args):
    spt.require(sys.platform == "linux" and platform.machine() == "x86_64"
                and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 11),
                "UNSUPPORTED", "Use Linux x86-64 and CPython 3.11.")
    selected = sorted(set(args.select))
    spt.require(selected and len(selected) == len(args.select) and set(selected) <= COMPONENTS.keys(),
                "SELECTION", "Select one or more distinct wheel profiles.")
    spt.require(("rag" in selected) == (args.vocabulary is not None),
                "VOCABULARY", "Supply --vocabulary exactly when selecting rag.")
    source = spt.directory(args.source.absolute())
    destination = args.delivery.absolute()
    spt.directory(destination.parent)
    spt.require(not os.path.lexists(destination) and not destination.is_relative_to(source),
                "NEW_DELIVERY", "Choose an unused delivery path outside the wheel source.")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        inputs, packed = Path(tmp) / "inputs", Path(tmp) / "packed"
        inputs.mkdir()
        entries, profiles = {}, {}
        for profile in selected:
            name, title = COMPONENTS[profile]
            profiles[profile] = prepare(profile, source, inputs / name, args.vocabulary)
            entries[name] = {"title": title, "version": 1, "guide": GUIDE, "requires": {}}
        (inputs / "components.json").write_bytes(spt.encode(entries))
        receipt = spt.pack(inputs, packed, 32 * spt.BLOCK)
        parts, split = spt.receive(packed, receipt["sha256"])
        for name, entry in parts.items():
            spt.assemble(packed, name, entry, split)
        receipt.update(
            kind="wheel-delivery", delivery=str(destination), profile_sha256=profiles,
            component_sha256={name: spt.sha(spt.encode(spt.material(c))) for name, c in parts.items()},
            transfer_bytes=sum(p.stat().st_size for p in spt.inventory(packed).values()),
            start_sha256=spt.sha((packed / "START-HERE.md").read_bytes()),
        )
        publish(packed, destination)
        return receipt


class Parser(spt.Parser):
    def error(self, message):
        raise spt.Problem("USAGE", f"{message}. See wheel_delivery.py --help.")


def main():
    os.umask(0o077)
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", type=Path, action=spt.Once, required=True, help="py311 download root")
    parser.add_argument("--delivery", type=Path, action=spt.Once, required=True, help="new output directory")
    parser.add_argument("--select", nargs="+", choices=COMPONENTS, action=spt.Once, required=True)
    parser.add_argument("--vocabulary", type=Path, action=spt.Once, help="cl100k_base file for rag")
    try:
        result = compose(parser.parse_args())
    except spt.Problem as exc:
        code, message = exc.code, str(exc)
    except (ValueError, BadZipFile, RuntimeError, OSError) as exc:
        code, message = "WHEEL_INPUT", f"Check approved wheel bytes, locks and destination. {exc}"
    else:
        print(json.dumps({"status": "ok", "result": result, "error": None}))
        return 0
    print(json.dumps({"status": "error", "result": None, "error": {"code": code, "message": message}}))
    return 1


if __name__ == "__main__":
    sys.exit(main())
