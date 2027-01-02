#!/usr/bin/env -S python3.12 -I -B
"""Prepare selected offline file jobs from a trusted Linux checkout and approved reporting wheels."""

import ctypes
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import sys
import tempfile
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from scripts import wheel_profile


spt = SimpleNamespace(**runpy.run_path(str(ROOT / "scripts/spt")))
CATALOG = "catalog/file-jobs.json"


def selected(roles, requested):
    names = set(requested)
    spt.require(len(names) == len(requested), "SELECTION", "Specify each file job only once.")
    spt.require(names and all(name in roles and roles[name].get("commands") for name in names),
                "SELECTION", "Select one or more file jobs from catalog/file-jobs.json.")
    entries = {name: {field: item[field] for field in spt.FIELDS} for name, item in roles.items()}
    spt.validate(entries, source=True)
    spt.check_graph(entries)
    target, _, _ = spt.resolve({}, entries, sorted(names))
    return target


def copy_role(source, name, item):
    paths = ["LICENSE", item["guide"], *item["files"]]
    if "module" in item:
        paths.append(item["module"])
    for relative in paths:
        spt.relative(relative)
        origin = ROOT / relative
        spt.require(origin.resolve() == origin and origin.is_file() and origin.stat().st_size,
                    "MISSING_SOURCE", f"Restore {relative} from the approved checkout.")
        dest = source / name / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, dest)


def publish(stage, destination):
    # Linux renameat2 with RENAME_NOREPLACE also protects an empty directory
    # created by another sender in the interval between staging and publication.
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as exc:
        raise spt.Problem("UNSUPPORTED", "Use a Linux sender with renameat2 support.") from exc
    at_fdcwd, no_replace = -100, 1
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if rename(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(destination), no_replace):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def compose(args):
    spt.require(sys.platform == "linux" and platform.machine() in ("x86_64", "amd64")
                and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12),
                "UNSUPPORTED", "Use Linux x86-64 with CPython 3.12.")
    destination = args.delivery.absolute()
    spt.directory(destination.parent)
    profile = spt.directory(args.profile.absolute())
    spt.require(not os.path.lexists(destination) and not destination.is_relative_to(profile)
                and destination.resolve() == destination,
                "NEW_DELIVERY", "Choose a new directory outside the profile, with an existing parent.")
    catalog = spt.read(ROOT / CATALOG)
    spt.require(catalog["format"] == "spt.file-jobs/1")
    roles = catalog["roles"]
    entries = selected(roles, args.select)
    spt.inventory(profile)
    wheel_profile.verify("reporting", profile, args.manifest_sha256)

    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        source, packed = Path(temp) / "source", Path(temp) / "delivery"
        for name in entries:
            copy_role(source, name, roles[name])
        # Bind each command map to the task itself. A new task must not change
        # the identity of the shared installed runner or other selected tasks.
        dispatch = {}
        seen = {"list", "check"}
        for name in entries:
            item = roles[name]
            if item.get("commands"):
                spt.require(not seen.intersection(item["commands"]), "SELECTION", "Use unique command names.")
                seen.update(item["commands"])
                dispatch[name] = {key: item[key] for key in ("commands", "module", "guide")}
                (source / name / "command-map.json").write_bytes(spt.encode(dispatch[name]))
        deps = source / "reporting/profile"
        shutil.copytree(profile, deps, symlinks=True)
        spt.inventory(deps)
        wheel_profile.verify("reporting", deps, args.manifest_sha256)
        (source / "components.json").write_bytes(spt.encode(entries))

        receipt = spt.pack(source, packed, 128 * 1024)
        parts, split = spt.receive(packed, receipt["sha256"])
        for role, entry in parts.items():
            spt.assemble(packed, role, entry, split)
        material = {key: spt.material(item) for key, item in parts.items()}
        common = material["job-output"]
        start = ROOT / "docs/tasks/file-jobs.md"
        spt.require(start.resolve() == start and start.is_file(), "MISSING_SOURCE", "Restore the setup guide.")
        shutil.copyfile(start, packed / "START-HERE.md")
        outer = sum((packed / p).stat().st_size for p in ("START-HERE.md", "catalog.json", "spt"))
        receipt.update(
            kind="file-jobs", delivery=str(destination), profile_sha256=args.manifest_sha256,
            component_sha256={k: spt.sha(spt.encode(c)) for k, c in material.items()},
            versions={k: c["version"] for k, c in material.items()},
            runner_sha256=common["files"]["scripts/file_jobs.py"]["sha256"],
            start_sha256=spt.sha((packed / "START-HERE.md").read_bytes()), tasks=dispatch,
            known_commands=sorted(cmd for item in roles.values() for cmd in item.get("commands", {})),
            transfer_bytes=outer + sum(receipt["payload_bytes"].values()),
        )
        publish(packed, destination)
        return receipt


class Parser(spt.Parser):
    def error(self, message):
        if self._reading:
            return super(spt.Parser, self).error(message)
        raise spt.Problem("INVALID_ARGUMENTS", f"{self.sentence(message)}. All options: {self.prog} --help")


def main():
    os.umask(0o077)
    me = spt.HELPER.typed()
    parser = Parser(prog=me, description=__doc__, allow_abbrev=False, guide="docs/tasks/file-jobs.md",
                    then="Carry the folder over, and send the checksums that it printed on another way.",
                    calls=[(f"{me} --profile wheels --manifest-sha256 SHA256 --delivery delivery --select report-directory file-inventory", "Two jobs, for a machine without internet")])
    parser.add_argument("--profile", required=True, type=Path, action=spt.Once, help="folder with the approved wheels")
    parser.add_argument("--manifest-sha256", required=True, action=spt.Once, help="checksum of the manifest in that folder, from the person who approved it")
    parser.add_argument("--delivery", required=True, type=Path, action=spt.Once, help="new folder for the delivery")
    parser.add_argument("--select", required=True, nargs="+", action=spt.Once,
                        help="one or more task IDs from docs/tasks/file-jobs.md")
    try:
        result = compose(parser.parse_args())
    except spt.Problem as exc:
        code, message = exc.code, str(exc)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        code, message = "INVALID_SOURCE", f"Check the approved catalog and wheel profile. {exc}"
    except (RuntimeError, OSError) as exc:
        code, message = "IO_ERROR", f"Check source files, space and atomic publication support. {exc}"
    else:
        print(json.dumps(spt.answer(result)))
        return 0
    print(json.dumps(spt.answer(error=(code, message))))
    return 1


if __name__ == "__main__":
    sys.exit(main())
