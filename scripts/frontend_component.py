#!/usr/bin/env python3
"""Pack a frontend delivery, or explicitly load a selected local image and verify its config."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

if __package__:
    from . import image_config_id, qualify_frontend
else:
    import image_config_id
    import qualify_frontend


ROOT = Path(__file__).resolve().parents[1]
BUILD, BROWSER = "frontend-build", "frontend-browser"
GUIDE = "docs/tasks/frontend-components.md"
PART_BYTES = 128 * 1024 * 1024


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def tag(component, version):
    return f"localhost/spt-{component}:{version}"


def setup(launcher, *args):
    proc = subprocess.run([sys.executable, "-I", launcher, *args, "--json"], stdout=subprocess.PIPE)
    reply = json.loads(proc.stdout)
    if reply["status"] != "ok":
        raise Failure(reply["error"]["code"])
    require(proc.returncode == 0, "SETUP_FAILED")
    return reply["result"]


def payload(component):
    yield "LICENSE"
    yield GUIDE
    yield "docs/tasks/component-setup.md"
    if component == BUILD:
        yield "scripts/frontend_component.py"
        yield "scripts/image_config_id.py"
        yield "scripts/qualify_frontend.py"
        yield "images/frontend-node-toolchain/Dockerfile"
        yield "docs/tasks/frontend-build.md"
        for name in qualify_frontend.DEPS:
            yield "requirements/frontend/" + name
        for name in qualify_frontend.FILES:
            yield "examples/frontend-build/" + name


def pack(args):
    build = args.component == BUILD
    require(build == (args.build_version is None), "SET_BUILD_VERSION_FOR_BROWSER_ONLY")
    require(all(0 < v < 2**31 for v in (args.version, args.build_version) if v is not None), "BAD_VERSION")
    require(not os.path.lexists(args.delivery), "NEW_DELIVERY")
    name = tag(args.component, args.version)
    descriptor = {
        "title": "Build and test the offline React example" if build else "Check the saved UI with Chromium",
        "version": args.version, "requires": {} if build else {BUILD: args.build_version}, "guide": GUIDE,
    }
    # Only the temporary, allowlisted sender tree and its one archive are recycled.
    with tempfile.TemporaryDirectory(dir=args.delivery.parent) as tmp:
        source = Path(tmp)
        (source / "components.json").write_text(json.dumps({args.component: descriptor}))
        folder = source / args.component
        for path in payload(args.component):
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)
        archive = folder / "image.tar"
        subprocess.run([args.engine, "image", "save", "--output", archive, name], check=True)
        with archive.open("rb") as stream:
            config = image_config_id.identity(stream)
        (folder / "config.id").write_text(config + "\n")
        result = setup(ROOT / "scripts/spt", "pack", source, args.delivery, "--part-bytes", str(PART_BYTES))
        return {**result, "tag": name, "config_id": config, "archive_bytes": archive.stat().st_size}


def has_tag(engine, alias):
    """An inspect failure cannot tell us whether loading would overwrite a tag."""
    if engine == "podman":
        proc = subprocess.run([engine, "image", "exists", alias], capture_output=True, timeout=30)
        require(proc.returncode in (0, 1), "IMAGE_LOOKUP_FAILED")
        return proc.returncode == 0
    proc = subprocess.run([engine, "image", "ls", "--all", "--format", "{{.Repository}}:{{.Tag}}"],
                          capture_output=True, text=True, timeout=30)
    tags = proc.stdout.splitlines()
    require(proc.returncode == 0 and all(":" in tag for tag in tags), "IMAGE_LOOKUP_FAILED")
    return alias in tags


def local_image(engine, name):
    # Some Podman stores import the archive under the shorter name.
    aliases = [name, name.removeprefix("localhost/")] if engine == "podman" else [name]
    for alias in aliases:
        if not has_tag(engine, alias):
            continue
        proc = subprocess.run([engine, "image", "inspect", "--format", "{{.Id}}", alias],
                              capture_output=True, text=True, timeout=30)
        require(proc.returncode == 0, "IMAGE_LOOKUP_FAILED")
        local = proc.stdout.strip().removeprefix("sha256:")
        require(re.fullmatch("[0-9a-f]{64}", local), "BAD_IMAGE_ID")
        return alias, local
    return None


def load(args):
    selection = setup(args.launcher, "status", "--root", args.root)
    require(args.component in selection["active"], "INACTIVE_COMPONENT")
    item = selection["active"][args.component]
    folder = Path(item["path"])
    expected = (folder / "config.id").read_text().strip()
    require(image_config_id.DIGEST.fullmatch(expected), "BAD_CONFIG_ID")
    name = tag(args.component, item["version"])
    image = local_image(args.engine, name)
    loaded = image is None
    if loaded:
        subprocess.run([args.engine, "image", "load", "--input", folder / "image.tar"],
                       stdout=subprocess.DEVNULL, check=True)
        image = local_image(args.engine, name)
    require(image, "CHECK_LOADED_TAG")
    alias, local = image
    # A local image ID may differ from its content-addressed configuration.
    # Stream the engine's own archive back without storing another tar.
    # Docker can interpret bare 64-character IDs as invalid repository names
    # during save. Keep the algorithm on that engine's immutable reference.
    reference = f"sha256:{local}" if args.engine == "docker" else local
    with subprocess.Popen([args.engine, "image", "save", reference], stdout=subprocess.PIPE) as proc:
        with proc.stdout as stream:
            config = image_config_id.identity(stream)
        require(proc.wait() == 0, "SAVE_FAILED")
    require(config == expected, "CONFIG_MISMATCH")
    return {"component": args.component, "revision": selection["revision"], "component_sha256": item["sha256"],
            "loaded": loaded, "tag": alias, "image_id": local, "config_id": config}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sender = commands.add_parser("pack", help="save localhost/spt-COMPONENT:VERSION into a new delivery")
    receiver = commands.add_parser("load", help="verify selection, load if absent and check local image contents")
    for command in (sender, receiver):
        command.add_argument("component", choices=(BUILD, BROWSER))
        command.add_argument("--engine", choices=("docker", "podman"), required=True)
    sender.add_argument("--version", type=int, required=True)
    sender.add_argument("--build-version", type=int, help="required frontend-build version for frontend-browser")
    sender.add_argument("--delivery", type=Path, required=True)
    receiver.add_argument("--launcher", type=Path, required=True, help="independently verified spt launcher")
    receiver.add_argument("--root", type=Path, required=True, help="private installation root")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(os.getuid() != 0, "USE_NON_ROOT")
        result = pack(args) if args.action == "pack" else load(args)
    except Failure as exc:
        code = str(exc)
    except (OSError, subprocess.SubprocessError):
        code = "CHECK_ENGINE_AND_PATHS"
    except (KeyError, AttributeError, ValueError, TypeError, EOFError, tarfile.TarError):
        code = "CHECK_COMPONENT_AND_ARCHIVE"
    else:
        print(json.dumps({"status": "ok", "result": result, "error": None}))
        return 0
    print(json.dumps({"status": "error", "result": None, "error": {"code": code}}))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
