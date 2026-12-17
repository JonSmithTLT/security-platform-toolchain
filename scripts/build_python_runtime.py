#!/usr/bin/env -S python3.11 -I -B
"""Build a local Python parent, optionally with its six offline consumers."""

import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile


ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from scripts import wheel_profile
from scripts.research_delivery import spt


# Stage only the job sources. A checkout can contain unrelated data bundles.
JOBS = ("schema-validator", "result-normalizers", "intel-ingest", "rag-indexer", "diff-impact", "eval-runner")
PARENT = "python-runtime"
RECIPE = ROOT / "images" / PARENT / "Dockerfile.offline"
ID = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
REF = re.compile(r"[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def engine(*command, build=False):
    proc = subprocess.run(command, stdout=sys.stderr if build else subprocess.PIPE, stdin=subprocess.DEVNULL,
                          timeout=900 if build else 60, text=True)
    if proc.returncode:
        action = "Build failed. Inspect the preceding build log" if build else "Check local images and the engine"
        raise spt.Problem("ENGINE", f"{action} (exit {proc.returncode}).")
    return proc.stdout


def identity(tool, ref):
    fields = engine(tool, "image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", ref).split()
    spt.require(len(fields) == 3 and ID.fullmatch(fields[0]) and fields[1:] == ["linux", "amd64"],
                "IMAGE_PLATFORM", f"Load a single Linux amd64 image for {ref}.")
    return "sha256:" + ID.fullmatch(fields[0])[1]


def check_tags(tool, tags):
    existing = set(engine(tool, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}").splitlines())
    spt.require(not existing.intersection(tags), "TAG_EXISTS", "Choose a new tag for the whole build.")


def default_driver():
    # Some Buildx releases have no inspect --format. Accept just one explicit daemon driver.
    details = engine("docker", "buildx", "inspect", "default")
    return re.findall(r"(?m)^Driver:[ \t]*(\S+)[ \t]*$", details) == ["docker"]


def check_inputs(args, tags):
    if args.engine == "docker":
        spt.require(os.environ.get("BUILDX_BUILDER", "default") == "default" and not os.environ.get("BUILDKIT_HOST")
                    and os.environ.get("DOCKER_BUILDKIT") != "0"
                    and default_driver(),
                    "BUILDER", "Use the default Docker daemon builder with BuildKit and preloaded images.")
    check_tags(args.engine, tags.values())
    for ref, digest in ((args.base, args.base_id), (args.python, args.python_id)):
        spt.require(REF.fullmatch(ref) and ID.fullmatch(digest), "USAGE",
                    "Supply local repository:tag references and full image configuration IDs.")
        spt.require(identity(args.engine, ref) == "sha256:" + ID.fullmatch(digest)[1],
                    "IMAGE_ID", f"Check the trusted configuration ID and local tag for {ref}.")


def job_context(folder, job):
    relative = Path("images") / job
    source, target = ROOT / relative, folder / relative
    target.mkdir(parents=True)
    names = ["Dockerfile", f"{job}.py", f"run-{job}.sh"]
    if job == "rag-indexer":
        names.append("search-documents.py")
    for name in names:
        with spt.file(source / name) as stream:
            (target / name).write_bytes(stream.read())
        # Three wrappers invoke their Python source as the non-root image user.
        (target / name).chmod(0o644)
    return target / "Dockerfile"


def build(args, completed):
    spt.require(sys.platform == "linux" and platform.machine() == "x86_64"
                and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 11),
                "UNSUPPORTED", "Use CPython 3.11 on Linux x86-64.")
    spt.require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", args.tag) and args.tag != "latest",
                "USAGE", "Use a new lowercase tag suffix other than latest.")
    jobs = JOBS if args.with_jobs else ()
    tags = {job: f"localhost/spt-{job}:{args.tag}" for job in (PARENT, *jobs)}
    source = spt.directory(args.profile.absolute())
    spt.inventory(source)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        # Use a private snapshot. Never give the engine the installation or checkout as a context.
        profile = stage / PARENT / "profile"
        shutil.copytree(source, profile, symlinks=True)
        wheel_profile.verify("runtime", profile, args.profile_sha256)
        approved = wheel_profile.approvals(wheel_profile.CHECKSUMS)
        for wheel in spt.read(profile / "wheel-profile.json", args.profile_sha256)["wheels"]:
            name = "core-python/" + wheel["filename"]
            spt.require(approved.get(name) == wheel["sha256"], "WHEEL_APPROVAL", f"Check py311-wheels.sha256 for {name}.")
        recipes = {PARENT: RECIPE, **{job: job_context(stage / job, job) for job in jobs}}
        check_inputs(args, tags)
        pull = "--pull=never" if args.engine == "podman" else "--pull=false"
        for job, recipe in recipes.items():
            tag = tags[job]
            options = ["--format=docker"] if args.engine == "podman" else ["--builder", "default"]
            base = args.base if job == PARENT else tags[PARENT]
            if job == PARENT:
                options.extend(["--build-arg", "PYTHON_IMAGE=" + args.python,
                                "--build-arg", "PROFILE_SHA256=" + args.profile_sha256])
            else:
                check_tags(args.engine, [tag])
                spt.require(identity(args.engine, base) == completed[PARENT]["id"],
                            "IMAGE_ID", "The parent tag changed during the build.")
            print(f"Building {tag} from {base}", file=sys.stderr, flush=True)
            engine(args.engine, "build", pull, "--platform=linux/amd64", "--network=none", *options,
                   "--build-arg", "BASE_IMAGE=" + base,
                   "-t", tag, "-f", str(recipe), str(stage / job), build=True)
            completed[job] = {"tag": tag, "id": identity(args.engine, tag)}
    return {"profile_sha256": args.profile_sha256, "images": completed, "deferred": ["symbolic"]}


class Parser(spt.Parser):
    def error(self, message):
        raise spt.Problem("USAGE", f"{message}. See build_python_runtime.py --help.")


def main():
    os.umask(0o077)
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True, action=spt.Once)
    parser.add_argument("--profile", required=True, type=Path, action=spt.Once)
    for key in ("profile-sha256", "base", "base-id", "python", "python-id", "tag"):
        parser.add_argument("--" + key, required=True, action=spt.Once)
    parser.add_argument("--with-jobs", action="store_true", help="also build all six local-only jobs")
    completed = {}
    try:
        result = build(parser.parse_args(), completed)
    except spt.Problem as exc:
        code, message = exc.code, str(exc)
    except (ValueError, OSError, BadZipFile, RuntimeError, subprocess.TimeoutExpired) as exc:
        code, message = "BUILD", f"Check the approved profile, local engine and disk space. {exc}"
    else:
        print(json.dumps({"status": "ok", "result": result, "error": None}))
        return 0
    print(json.dumps({"status": "error", "result": None,
                      "error": {"code": code, "message": message, "completed": completed}}))
    return 1


if __name__ == "__main__":
    sys.exit(main())
