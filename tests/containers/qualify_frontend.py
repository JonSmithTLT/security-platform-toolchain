#!/usr/bin/env python3
"""Build a locked React example offline, then optionally check it in an independent browser image."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "examples/frontend-build"
PACKAGE = ROOT / "requirements/frontend"
FILES = ("index.html", "style.css", "main.jsx", "choice.mjs", "choice.test.mjs",
         "public/compass.json", "public/gauge.json", "build.cjs", "browser.cjs")
DEPS = ("package.json", "package-lock.json")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def inventory(proof):
    """Bind subsequent browser checks to the exact compiled sites and runner."""
    require(proof.is_dir() and not proof.is_symlink(), "missing_proof")
    files, size = {}, 0
    for path in proof.rglob("*"):
        require(not path.is_symlink(), "unexpected_link")
        if path.is_dir():
            continue
        info = path.stat()
        require(path.is_file() and (info.st_uid, info.st_gid) == (os.getuid(), os.getgid())
                and os.access(path, os.R_OK | os.W_OK), "check_output_owner")
        files[path.relative_to(proof).as_posix()] = sha(path)
        size += info.st_size
    assets = {name: value for name, value in files.items() if name.startswith(("first/", "current/"))}
    for site in ("first", "current"):
        require(site + "/index.html" in assets and all(
            any(name.startswith(site + "/assets/") and name.endswith(ext) for name in assets)
            for ext in (".css", ".js")), "missing_assets")
    require(files["first/index.html"] != files["current/index.html"], "unchanged_build")
    return dict(proof_sha256=digest(files), proof_bytes=size, assets=assets)


def inspect(engine, image):
    require(image and not image.startswith("-") and not any(c.isspace() for c in image), "bad_image")
    proc = subprocess.run([engine, "image", "inspect", image], timeout=30, capture_output=True)
    require(proc.returncode == 0, "image_not_loaded")
    info, = json.loads(proc.stdout)
    require(isinstance(info["Id"], str), "bad_image")
    image_id = info["Id"].removeprefix("sha256:")
    require(re.fullmatch("[0-9a-f]{64}", image_id) and info["Architecture"] == "amd64"
            and info["Os"] == "linux", "need_linux_amd64")
    return {"image_id": image_id, "image_bytes": info["Size"]}


def run(engine, image, stamp, mounts, cwd, script):
    identity = ["--userns=keep-id"] if engine == "podman" else []
    command = [
        engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs=/tmp:rw,nosuid,nodev",
        "--shm-size=256m", *identity, "--user", f"{os.getuid()}:{os.getgid()}",
        "-e", "HOME=/tmp", "-e", "SPT_BUILD_ID=" + stamp, "--workdir", cwd,
    ]
    for source, target, mode in mounts:
        command.extend(["-v", f"{source}:{target}:{mode},Z"])
    start = time.monotonic()
    proc = subprocess.run(
        [*command, "--entrypoint", "node", image["image_id"], script], stdin=subprocess.DEVNULL,
        capture_output=True, timeout=300,
    )
    require(proc.stdout, "check_image_and_mounts")
    result = json.loads(proc.stdout)
    require(isinstance(result, dict), "invalid_reply")
    require(proc.returncode == 0 and "failure" not in result, result.get("failure", "container_failed"))
    return {**result, **image, "seconds": round(time.monotonic() - start, 3)}


def build(engine, image, output):
    dockerfile = (ROOT / "images/tools-base/Dockerfile").read_text()
    base, = re.findall(r"^FROM (docker\.io/library/rockylinux:8\.10@sha256:[0-9a-f]{64}) AS updated$", dockerfile, re.M)
    sources = {file: SOURCE / file for file in FILES} | {file: PACKAGE / file for file in DEPS}
    inputs = {name: sha(path) for name, path in sources.items()}
    stamp = digest(inputs)[:12]
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=output) as directory:
        stage = Path(directory) / "stage"
        work = Path(directory) / "work"
        work.mkdir()
        for name, path in sources.items():
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, stage / name)
        receipt = run(engine, image, stamp, [(stage, "/inputs", "ro"), (work, "/work", "rw")],
                      "/work", "/inputs/build.cjs")
        require(receipt["manifest"] == inputs["package.json"] and receipt["lock"] == inputs["package-lock.json"]
                and all(sha(path) == inputs[name] == sha(stage / name) for name, path in sources.items()),
                "input_changed")
        require(receipt["install"] == "ok" and receipt["tests"] == 2 and receipt["cache_control"] == "ENOTCACHED"
                and receipt["builds"] == ["first", "current"], "incomplete_build")
        proof = work / "proof"
        receipt.update(base_input=base, inputs=inputs, stamp=stamp, **inventory(proof))
        proof.rename(output / "proof")
    (output / "build.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def verify_views(result, receipt):
    require(result["playwright"] == receipt["playwright"], "runner_mismatch")
    require(result["chromium"] == receipt["expected_chromium"] and
            result["revision"] == receipt["expected_revision"], "browser_mismatch")
    require(result["chromium"] and result["revision"] and re.fullmatch("[0-9a-f]{64}", result["executable_sha256"]),
            "missing_browser")
    require(len(result["views"]) == 3, "incomplete_browser_check")
    for view, (site, width) in zip(result["views"], (("first", 1280), ("current", 1280), ("current", 375))):
        require(view["id"] == receipt["stamp"] + "-" + site and view["width"] == width, "wrong_build")
        require(view["controls"] == ([] if site == "first" else ["stale", "blank", "failed"]), "missing_controls")
        require(view["releases"] == [
            {"id": "compass", "text": "Compass 1.8 / build 41", "citation": "compass/1.8/notes.md · revision 6"},
            {"id": "gauge", "text": "Gauge 1.8 / build 73", "citation": "gauge/1.8/notes.md · revision 9"},
        ], "wrong_release")


def check_browser(engine, image, output, receipt):
    proof = output / "proof"
    expected = inventory(proof)
    require(all(receipt[key] == value for key, value in expected.items()), "changed_proof")
    result = run(engine, image, receipt["stamp"], [(proof, "/proof", "ro")], "/proof", "browser.cjs")
    verify_views(result, receipt)
    require(inventory(proof) == expected, "changed_proof")
    return {"status": "ok", **result}


def answer(data=None, error=None):
    """The one form of every SPT answer, as in commands/answer.py. The receiver has only this file."""
    return {"schema": "spt.answer/1", "data_schema": "spt.frontend-check/1", "status": "error" if error else "ok",
            "gaps": [], "next": None, "data": data, "error": error}


class Parser(argparse.ArgumentParser):
    """Wrong options give a program an answer too, as in commands/answer.py."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(json.dumps(answer(error={"code": "INVALID_ARGUMENTS", "message": f"{self.prog}: {message}", "retry": "no"})))
        self.exit(2)


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True)
    parser.add_argument("--output", required=True, type=Path, help="new build directory or retained browser inputs")
    parser.add_argument("carrier", nargs="?", help="local frontend carrier, omit to check an existing build")
    parser.add_argument("--browser", help="local image with matched Chromium, Node and libraries")
    args = parser.parse_args()
    if not args.carrier and not args.browser:
        parser.error("supply a carrier or --browser")
    os.umask(0o077)
    phase = "build" if args.carrier else "reopen"
    try:
        require(os.getuid() != 0, "use_non_root_user")
        output = args.output.resolve()
        require(not args.output.is_symlink() and ":" not in str(output), "bad_output")
        if args.carrier:
            require(not output.exists(), "use_new_output")
            receipt = build(args.engine, inspect(args.engine, args.carrier), output)
        else:
            receipt = json.loads((output / "build.json").read_bytes())
        browser = {"status": "unavailable"}
        if args.browser:
            phase = "browser"
            browser = check_browser(args.engine, inspect(args.engine, args.browser), output, receipt)
        result = dict(engine=args.engine, uid=os.getuid(), gid=os.getgid(), build=receipt, browser=browser)
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as err:
        code = str(err) if type(err) is ValueError and re.fullmatch("[a-z_]+", str(err)) else "check_prerequisites"
        print(json.dumps(answer(error={"code": code.upper(), "message": f"The check stopped at the stage {phase}. The guide says what each code means.",
                                       "retry": "no", "stage": phase})))
        return 1
    print(json.dumps(answer(result)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
