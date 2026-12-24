#!/usr/bin/env -S python3.12 -I
"""Compose three independently approved Linux deliveries into one offline research preview."""

import ctypes
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import sys
import tarfile
import tempfile
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    # Under -I only add the reviewed source tree, never a received directory.
    sys.path.insert(0, str(ROOT))

from commands.ghidra_reader import profile
from scripts import delivery_plan, delivery_verify, image_component, image_config_id, reader_component


LAUNCHER = ROOT / "scripts/spt"
spt = SimpleNamespace(**runpy.run_path(str(LAUNCHER)))
require = spt.require
INPUTS = {"reader": {"ghidra-reader"}, "saved": {"saved-jobs", "reporting"}, "source": {"source-search"}}
MANIFEST = "profile/wheel-profile.json"
NOTICES = """# Scope and notices

The SPT source and guides carry the accompanying MIT LICENSE. The reader
archive and reporting wheels contain separately licensed software. Retain
their packaged notices, including those inside the image and wheel files.
Check the approved upstream license, notice and source requirements for
each build before sharing it. Obtain any required additional materials
from the sender.

inventory.json and bom.cdx.json list files grouped by task component.
They do not enumerate every package inside the reader image, wheel
dependency or host runtime.
Keep the upstream build records and any required package-level SBOMs.
The catalog covers this verification component, including these notices.
Authenticate the catalog, starter and launcher with the separate receipt.
"""


class Parser(spt.Parser):
    def error(self, message):
        raise spt.Problem("USAGE", "Check the research sender arguments with --help.")


def arguments():
    parser = Parser(description=__doc__, allow_abbrev=False)
    for role in INPUTS:
        parser.add_argument(f"--{role}", type=Path, required=True, action=spt.Once, metavar="DIR")
        parser.add_argument(f"--{role}-sha256", required=True, action=spt.Once, metavar="CATALOG_SHA256")
    parser.add_argument("--delivery", type=Path, required=True, action=spt.Once, help="new output directory")
    parser.add_argument("--verify-version", type=int, required=True, action=spt.Once,
                        help="new positive revision for changed guide, inventory or verification files")
    parser.add_argument("--part-bytes", type=int, action=spt.Once, help="output split size, default 128 MiB")
    parser.add_argument("--json", action="store_true", help="emit one structured receipt or error")
    return parser.parse_args()


def names(directory, expected):
    left = set(expected)
    for item in spt.directory(directory).iterdir():
        require(item.name in left, "EXTRA_INPUT", "Use only the original pack output.")
        left.remove(item.name)
    require(not left, "MISSING_INPUT", "Restore the complete original delivery.")


def matches(path, expected):
    with spt.file(path) as stream:
        return stream.read(len(expected) + 1) == expected


def receive(role, path, digest, launcher):
    """Authenticate a complete envelope. Never execute a supplied launcher or helper."""
    try:
        require(spt.SHA.fullmatch(digest), "TRUST_REQUIRED", "Supply an independent catalog SHA-256.")
        names(path, {"spt", "START-HERE.md", "catalog.json", "parts"})
        entries, split = spt.receive(path, digest)
        require(entries.keys() == INPUTS[role], "WRONG_COMPONENTS", "Use the matching complete catalog.")
        require(matches(path / "spt", launcher), "WRONG_LAUNCHER", "Use packs made by this reviewed launcher.")
        require(matches(path / "START-HERE.md", spt.START.encode()), "WRONG_STARTER", "Check the original pack.")
        names(path / "parts", entries)
        return entries, split
    except spt.Problem as exc:
        raise spt.Problem(exc.code, f"Check --{role}. {exc}") from exc


def saved_files():
    files = {"LICENSE", "SHA256SUMS", "docs/contributing/wheel-profiles.md"}
    for group in ("saved_search", "saved_vectors", "saved_jobs"):
        files.update((ROOT / f"commands/{group}.files").read_text(encoding="utf-8").splitlines())
    files.update(f"docs/tasks/{task}.md" for task in (
        "ghidra-export", "saved-vector-recovery", "saved-program-jobs", "reader-component",
        "ghidra-reader", "ghidra-server", "ghidra-data", "linux-container-access", "program-import",
        "program-job", "program-relevance", "embedding-client", "saved-job-components",
        "reporting-component", "component-setup",
    ))
    return files


def check_roles(items, verify_version):
    """Constrain the pilot to the file sets and interfaces of the existing senders."""
    versions = delivery_plan.pilot_versions(
        verify_version=verify_version, reader_version=items["ghidra-reader"]["version"])
    require(set(items) | {"verify"} == set(delivery_plan.pilot_ids()) == versions.keys(),
            "WRONG_COMPONENTS", "Check the reviewed delivery plan.")
    reader_guide = items["ghidra-reader"]["guide"]
    require(reader_guide in (reader_component.GUIDE, reader_component.RECOVERY),
            "WRONG_COMPONENT", "Check the reader guide.")
    try:
        archive = {p for _, p in reader_component.payload(reader_guide == reader_component.RECOVERY)}
    except image_component.Failure as exc:
        raise spt.Problem("INVALID_READER", "Check the sender's reader source file list.") from exc
    archive.update({"profile.json", "reader.json", "config.id", "image.tar"})
    wheels = {p for p in items["reporting"]["files"] if Path(p).parent == Path("profile/wheels")
              and p.endswith(".whl")}
    require(len(wheels) == 6, "WRONG_COMPONENT", "Request the verified six-wheel reporting profile.")
    reporting = wheels | {
        "LICENSE", "docs/tasks/reporting-component.md", MANIFEST, "profile/requirements.txt",
        "commands/file_jobs/workers/schema-validator.py", "schemas/job-report.schema.json",
        "schemas/tool-result.schema.json", "schemas/artifact-manifest.schema.json",
        "examples/validate-job-report/valid/job-report.json", "examples/validate-job-report/invalid/job-report.json",
    }
    source = {"LICENSE", "commands/source_git.py", "commands/source_search.py", "commands/source_mcp.py",
              "commands/source_c.py", "commands/source_index.py", "commands/source_trace.py",
              "docs/tasks/source-component.md", "meter.bundle"}
    for name, title, guide, required, files in (
        ("ghidra-reader", "Read one saved Ghidra program", reader_guide, {}, archive),
        ("reporting", "Validate a job report with six pinned wheels",
         "docs/tasks/reporting-component.md", {}, reporting),
        ("saved-jobs", "Import a saved program and check cited search results",
         "docs/tasks/saved-job-components.md", {"reporting": versions["reporting"]}, saved_files()),
        ("source-search", "Find exact text and cite the Git commit, file and line",
         "docs/tasks/source-component.md", {}, source),
    ):
        c = items[name]
        require(c["version"] == versions[name] and c["requires"] == required and c["guide"] == guide
                and c["title"] == title and c["files"].keys() == files
                and all(row["bytes"] for row in c["files"].values()),
                "WRONG_COMPONENT", f"Check the approved {name} revision, descriptor and file set.")
    spt.check_graph(items)


def check_records(stage, items):
    """Check internal references without installing wheels, importing clients or loading images."""
    reader = stage / "ghidra-reader"
    for file in ("reader.json", "profile.json", "config.id"):
        require(items["ghidra-reader"]["files"][file]["bytes"] <= spt.MAX_JSON,
                "INVALID_READER", "Check the reader metadata size.")
    try:
        config = profile.load(reader / "profile.json")
        record = reader_component.receipt(reader / "reader.json", config, transferred=True)
        with spt.file(reader / "image.tar") as stream:
            identity = image_config_id.identity(stream)
        require(record["wheel_count"] == len(profile.pins(config))
                and matches(reader / "config.id", (identity + "\n").encode()),
                "INVALID_READER", "Check the approved profile, wheel count and image config ID.")
    except (image_component.Failure, ValueError, KeyError, TypeError, AttributeError, EOFError, tarfile.TarError) as exc:
        raise spt.Problem("INVALID_READER", "Request the matching reader profile and build receipt.") from exc

    files = items["reporting"]["files"]
    manifest = spt.read(stage / "reporting" / MANIFEST)
    wheels = [{"filename": Path(p).name, "sha256": row["sha256"], "size_bytes": row["bytes"]}
              for p, row in files.items() if p.endswith(".whl")]
    require(isinstance(manifest, dict) and manifest.get("format") == "spt.wheel-profile/1"
            and manifest.get("profile") == "reporting" and manifest.get("target") == "cp312-manylinux_2_28_x86_64"
            and manifest.get("requirements_sha256") == files["profile/requirements.txt"]["sha256"]
            and isinstance(manifest.get("wheels"), list)
            and sorted(map(spt.encode, manifest["wheels"])) == sorted(map(spt.encode, wheels)),
            "INVALID_REPORTING", "Verify the original reporting profile against its approved digest.")

    saved = items["saved-jobs"]["files"]
    expected = sorted(f"{row['sha256']}  {path}" for path, row in saved.items() if path != "SHA256SUMS")
    require(saved["SHA256SUMS"]["bytes"] <= spt.MAX_JSON and
            sorted((stage / "saved-jobs/SHA256SUMS").read_text().splitlines()) == expected,
            "INVALID_SAVED", "Verify the saved client file list and checksums.")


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
    require(sys.platform == "linux" and platform.machine() in ("x86_64", "amd64"),
            "UNSUPPORTED", "Use Linux x86-64.")
    split = reader_component.PART_BYTES if args.part_bytes is None else args.part_bytes
    require(0 < split < 2**63 and spt.version(args.verify_version), "USAGE",
            "Use a positive part size below 2^63 and a positive verify revision below 2^31.")
    dest = args.delivery.absolute()
    spt.directory(dest.parent)
    require(not os.path.lexists(dest), "NEW_DELIVERY", "Choose a new delivery path.")
    launcher = LAUNCHER.read_bytes()
    inputs, items, digests = {}, {}, {}
    for role in INPUTS:
        path = getattr(args, role).absolute()
        require(not dest.is_relative_to(path), "OVERLAP", "Keep the output outside all inputs.")
        digests[role] = getattr(args, f"{role}_sha256")
        entries, original_split = receive(role, path, digests[role], launcher)
        for name, entry in entries.items():
            inputs[name] = path, entry, original_split
            items[name] = spt.material(entry)
    check_roles(items, args.verify_version)

    # Reject impossible splits before creating potentially thousands of files.
    # These are lower bounds. The packer still enforces its exact final limits.
    sizes = [row["bytes"] for item in items.values() for row in item["files"].values()]
    parts = [(size + split - 1) // split for size in sizes]
    require(max(parts) <= 100000 and sum(parts) * 66 <= spt.MAX_JSON, "TOO_MANY_PARTS",
            "Increase --part-bytes to fit the transfer catalog.")
    required = 2 * sum(sizes)
    require(shutil.disk_usage(dest.parent).free >= required, "NO_SPACE",
            f"Reserve at least {required} bytes plus verification and filesystem overhead.")

    with tempfile.TemporaryDirectory(dir=dest.parent) as work:
        source = Path(work) / "source"
        target = Path(work) / "packed"
        for name, (path, entry, original_split) in inputs.items():
            spt.assemble(path, name, entry, original_split, source / name)
        check_records(source, items)
        verify = source / "verify"
        verify.mkdir()
        delivery_verify.write_evidence(verify, items)
        shutil.copyfile(ROOT / "LICENSE", verify / "LICENSE")
        shutil.copyfile(ROOT / "docs/tasks/research-delivery.md", verify / "GUIDE.md")
        (verify / "NOTICES.md").write_text(NOTICES, encoding="utf-8")
        descriptors = {k: {field: c[field] for field in spt.FIELDS} for k, c in items.items()}
        descriptors["verify"] = {"version": args.verify_version, "title": "Verify the offline research selection",
                                 "requires": {}, "guide": "GUIDE.md"}
        (source / "components.json").write_bytes(spt.encode(descriptors))
        receipt = spt.pack(source, target, split)
        entries, _ = spt.receive(target, receipt["sha256"])
        materials = {k: spt.material(c) for k, c in entries.items()}
        require(all(items[k] == materials[k] for k in items) and receipt["launcher_sha256"] == spt.sha(launcher),
                "SOURCE_CHANGED", "The reviewed inputs changed during packing. Retry with stable inputs.")
        evidence = materials["verify"]["files"]
        require(evidence.keys() == {"inventory.json", "bom.cdx.json", "delivery_verify.py",
                                    "GUIDE.md", "NOTICES.md", "LICENSE"} and all(r["bytes"] for r in evidence.values()),
                "INCOMPLETE_EVIDENCE", "Check the verification component.")
        shutil.copyfile(verify / "GUIDE.md", target / "START-HERE.md")
        outer_bytes = sum((target / p).stat().st_size for p in ("catalog.json", "spt", "START-HERE.md"))
        receipt.update(delivery=str(dest), input_sha256=digests, part_bytes=split,
                       transfer_bytes=sum(receipt["payload_bytes"].values()) + outer_bytes,
                       file_only_bytes=sum(receipt["payload_bytes"][k] for k in materials
                                           if k != "ghidra-reader") + outer_bytes,
                       versions={k: c["version"] for k, c in materials.items()},
                       component_sha256={k: spt.sha(spt.encode(c)) for k, c in materials.items()},
                       profile_sha256=items["reporting"]["files"][MANIFEST]["sha256"],
                       start_sha256=evidence["GUIDE.md"]["sha256"],
                       verifier_sha256=evidence["delivery_verify.py"]["sha256"])
        publish(target, dest)
        return receipt


def main():
    os.umask(0o077)
    try:
        args = arguments()
        result = compose(args)
    except spt.Problem as exc:
        code, message = exc.code, str(exc)
    except (ValueError, RecursionError):
        code, message = "INVALID_METADATA", "Check the approved catalogs, profiles and verification records."
    except (OSError, RuntimeError):
        code, message = "IO_ERROR", "Check input paths, space and support for atomic publication on Linux."
    except KeyboardInterrupt:
        code, message = "CANCELLED", "Check whether the delivery was published before retrying."
    else:
        print(json.dumps({"status": "ok", "result": result, "error": None}, indent=None if args.json else 2))
        return 0
    if "--json" in sys.argv[1:]:
        print(json.dumps({"status": "error", "result": None, "error": {"code": code, "message": message}}))
    else:
        print(f"{code}  {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
