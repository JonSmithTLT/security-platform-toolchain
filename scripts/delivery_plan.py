"""Preview an opt-in saved-program delivery from a trusted source tree."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
# Compare literal inputs. Do not ask Make to evaluate a checkout or local overrides.
MAKE_IMAGES = tuple("""
    base python-wheelhouse-py311 frontend-node-toolchain python-runtime
    schema-validator result-normalizers c-cpp-analysis coverage-tools harness-builder
    fuzzing protocol-fuzzing crash-triage replay-runner sbom osv-scanner secrets
    image-scanner re-lightweight yara intel-ingest rag-indexer diff-impact
    dependency-review ghidra-base ghidra-exporter ghidra-mcp eval-runner gitnexus
    semgrep codeql corpus-tools symbolic
""".split())
READER = "images/ghidra-mcp/Dockerfile.reader"
ALTERNATES = (
    "images/base/Dockerfile.rocky8",
    "images/c-cpp-analysis/Dockerfile.rocky8",
    "images/fuzzing/Dockerfile.rocky8",
    READER,
    "images/protocol-fuzzing/Dockerfile.rocky8",
    "images/python-runtime/Dockerfile.offline",
)
BROWSER = "mcr.microsoft.com/playwright@sha256:eac9b0a5312cdab40ee8c2429df5bf19bffdccf8f3bf3c42268e173f97541645"
EVIDENCE = ("sbom", "image-scanner", "secrets", "osv-scanner")
DUTIES = (".github/workflows/ci.yml", "make test", "make verify-offline")


class Task(NamedTuple):
    guide: str
    payload: str
    needs: tuple[str, ...]
    check: str
    inputs: tuple[str, ...]


TASKS = {
    "verify": Task(
        "delivery-plan", "Delivery inventory and checks", ("GNU coreutils", "jq"),
        "Verify the trusted launcher, catalog and received files before use.",
        ("scripts/spt",),
    ),
    "reporting": Task(
        "reporting-component", "Validator, samples, schemas and six reporting wheels", ("venv", "jq"),
        "Accept the valid report and reject the invalid one.",
        ("docs/tasks/saved-job-components.md", "scripts/wheel_profile.py", "requirements/py311/core-python.lock",
         "images/schema-validator/schema-validator.py"),
    ),
    "saved-jobs": Task(
        "saved-job-components", "Saved-program client", ("SQLite via Python sqlite3",),
        "Import a saved export with independent controls and reopen a citation offline.",
        ("commands/saved_search.files", "commands/saved_vectors.files", "commands/saved_jobs.files"),
    ),
    "source-search": Task(
        "source-component", "Exact Git reader, stdio server and sample history",
        ("Git in /usr/bin or /bin", "writable /tmp"),
        "Search the sample at two commits and reopen the cited line.",
        ("commands/source_git.py", "commands/source_search.py", "commands/source_mcp.py",
         "scripts/qualify_gitnexus.py"),
    ),
    "ghidra-reader": Task(
        "reader-component", "Headless reader image, profile, receipt, tools and sample",
        ("jq", "matching Docker or rootless Podman with keep-id:uid=1001,gid=1001", "cc for the sample"),
        "Load explicitly and check the local sample offline. Check saved server access separately.",
        ("scripts/reader_component.py", "catalog/versions/ghidra-reader.json",
         "commands/ghidra_reader/build.py", "images/base/Dockerfile.rocky8", READER),
    ),
}
REQUIRES = {"saved-jobs": {"reporting": 1}}


class PlanError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def pilot_ids() -> tuple[str, ...]:
    """Complete role set, in deterministic display order."""
    return tuple(TASKS)


def pilot_versions(*, verify_version: int = 1, reader_version: int = 1) -> dict[str, int]:
    """Component revisions, distinct from tool versions and content digests."""
    versions = {"verify": verify_version, "reporting": 1, "saved-jobs": 4,
                "source-search": 2, "ghidra-reader": reader_version}
    for name, value in versions.items():
        if type(value) is not int or not 0 < value < 2**31:
            raise PlanError("VERSION", f"Choose a {name} revision from 1 through 2147483647.")
    return versions


def check_input(root, path):
    source = root / path
    if not source.is_file() or source.is_symlink():
        raise PlanError("MISSING_INPUT", f"Restore the ordinary source file {path}.")
    return source


def comparison(root):
    makefile = check_input(root, "Makefile").read_text(encoding="utf-8")
    declarations = re.findall(r"^ *(?:(?:override|export|private)[ \t]+)*IMAGES[ \t]*[:+?!]*=.*$", makefile, re.M)
    match = re.fullmatch(r"IMAGES[ \t]*:=[ \t]*(.+)", declarations[0]) if len(declarations) == 1 else None
    if not match or tuple(match[1].split()) != MAKE_IMAGES:
        raise PlanError("INVENTORY_DRIFT", "Review the single literal IMAGES := list in Makefile.")
    prerequisites = {}
    for name, line in re.findall(r"^([a-z0-9-]+):(.*)$", makefile, re.M):
        if name not in MAKE_IMAGES:
            continue
        deps = line.partition("#")[0].split()
        if name in prerequisites or set(deps) - {"base", "ghidra-base", "python-runtime", "python-wheelhouse-image"}:
            raise PlanError("INVENTORY_DRIFT", f"Review the single literal {name} rule in Makefile.")
        prerequisites[name] = deps
    if set(prerequisites) != set(MAKE_IMAGES):
        raise PlanError("INVENTORY_DRIFT", "Review the literal image targets and prerequisites in Makefile.")
    expected = {f"images/{name}/Dockerfile" for name in MAKE_IMAGES} | set(ALTERNATES)
    for path in sorted(expected):
        check_input(root, path)
    actual = {path.relative_to(root).as_posix() for path in root.glob("images/*/Dockerfile*")}
    if expected != actual:
        raise PlanError("INVENTORY_DRIFT", "Review unlisted recipes under images/*/Dockerfile*.")
    browser = check_input(root, ".github/ci/qualify-frontend.sh").read_text(encoding="utf-8")
    if re.findall(r"^runtime=(.*)$", browser, re.M) != [BROWSER]:
        raise PlanError("INVENTORY_DRIFT", "Review the browser runtime in .github/ci/qualify-frontend.sh.")
    evidence = check_input(root, "scripts/collect-release-evidence.sh").read_text(encoding="utf-8")
    if set(re.findall(r"/spt-([a-z0-9-]+):\$\{TAG\}", evidence)) != set(EVIDENCE):
        raise PlanError("INVENTORY_DRIFT", "Review sender tools in scripts/collect-release-evidence.sh.")
    return {
        "make_images": match[1].split(), "alternate_recipes": list(ALTERNATES),
        "external_browser": BROWSER, "make_prerequisites": prerequisites,
        "release_evidence_tools": list(EVIDENCE), "existing_checks": list(DUTIES),
    }


def plan(selected, *, verify_version=1, reader_version=None, root=ROOT):
    """Return a JSON-compatible preview. No build, host probing, packing or verification."""
    requested = set()
    for position, name in enumerate(selected, 1):
        if name not in TASKS:
            raise PlanError("UNSUPPORTED", f"Unknown task at position {position}. Choose from "
                            + ", ".join(pilot_ids()) + ".")
        requested.add(name)
    if not requested - {"verify"}:
        raise PlanError("SELECTION", "Select at least one task to accompany verify.")
    if reader_version is not None and "ghidra-reader" not in requested:
        raise PlanError("SELECTION", "Select ghidra-reader to specify a reader revision.")
    versions = pilot_versions(verify_version=verify_version,
                              reader_version=1 if reader_version is None else reader_version)
    included = requested | {"verify"}
    for name in requested:
        for dep, version in REQUIRES.get(name, {}).items():
            if versions.get(dep) != version:
                raise PlanError("DEPENDENCY", f"{name} requires {dep} revision {version}.")
            included.add(dep)
    baseline = comparison(root)
    components, sources, checks = {}, {}, {}
    needs = ["Linux x86-64", "Bash", "CPython 3.11", "private local storage"]
    for name in pilot_ids():
        if name not in included:
            continue
        task = TASKS[name]
        sources[name] = [f"docs/tasks/{task.guide}.md", *task.inputs]
        for path in sources[name]:
            check_input(root, path)
        needs.extend(item for item in task.needs if item not in needs)
        checks[name] = task.check
        components[name] = {"version": versions[name], "requires": dict(REQUIRES.get(name, {})),
                            "payload": task.payload, "extra_needs": list(task.needs),
                            "kind": "image" if name == "ghidra-reader" else "files"}
    images = ["ghidra-reader"] if "ghidra-reader" in components else []
    return {
        "format": "spt.delivery-plan/1", "mode": "preview",
        "requested": [name for name in pilot_ids() if name in requested],
        "comparison": baseline, "sender": {"inputs": sources, "image_recipes": [READER] if images else []},
        "combined_media": {"components": list(pilot_ids()), "images": ["ghidra-reader"]},
        "recipient": {"components": components, "images": images, "needs": needs},
        "checks_to_run": checks,
    }


def describe(result):
    old, delivery = result["comparison"], result["recipient"]
    print("Saved-program preview only. Nothing built, packed, installed or tested.")
    print("Requested:", ", ".join(result["requested"]))
    print("Selected image roles:", len(delivery["images"]), "| Make inventory:", len(old["make_images"]))
    print("Combined media still carries all five components, including the reader image.")
    for name, row in delivery["components"].items():
        print(f"  {name} {row['version']} ({row['kind']}) - {row['payload']}")
        for dep, version in row["requires"].items():
            print(f"    Requires {dep} {version}")
        print("    Check:", result["checks_to_run"][name])
        print("    Task guide:", result["sender"]["inputs"][name][0])
    print("Receiver needs:", ", ".join(delivery["needs"]))
    print("Sender image recipes:", ", ".join(result["sender"]["image_recipes"]) or "none")
    parents = sorted({dep for deps in old["make_prerequisites"].values() for dep in deps})
    print("Existing Make prerequisites:", ", ".join(parents))
    print("Existing release evidence tools:", ", ".join(old["release_evidence_tools"]))
    print("Keep existing checks:", ", ".join(old["existing_checks"]))
    print("Alternate recipes:", ", ".join(old["alternate_recipes"]))
    print("External browser outside this plan:", old["external_browser"])


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise PlanError("USAGE", "Use --select with task IDs. See --help for options.")


def main(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--select", required=True, action="extend", nargs="+", metavar="ID",
                        help="Choose reporting, saved-jobs, source-search or ghidra-reader. Includes verify.")
    parser.add_argument("--verify-version", type=int, default=1, help="Inventory revision (default 1)")
    parser.add_argument("--reader-version", type=int, help="Selected reader revision (default 1)")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
        for option in ("--reader-version", "--verify-version"):
            if sum(arg.partition("=")[0] == option for arg in argv) > 1:
                raise PlanError("USAGE", f"Specify {option} only once.")
        result = plan(args.select, verify_version=args.verify_version, reader_version=args.reader_version)
    except (PlanError, OSError, UnicodeError) as error:
        code, message = (error.code, str(error)) if isinstance(error, PlanError) else (
            "READ_ERROR", "Check source tree permissions and UTF-8 inputs.")
        if "--json" in argv:
            print(json.dumps({"status": "error", "result": None, "error": {"code": code, "message": message}}))
        else:
            print(f"{code}: {message}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"status": "ok", "result": result, "error": None}, sort_keys=True))
    else:
        describe(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
