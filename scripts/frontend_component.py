#!/usr/bin/env python3
"""Pack a frontend delivery, or explicitly load a selected local image and verify its config."""

import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

if __package__:
    from . import image_component, qualify_frontend
else:
    import image_component
    import qualify_frontend


Failure = image_component.Failure
require = image_component.require
ROOT = Path(__file__).resolve().parents[1]
BUILD, BROWSER = "frontend-build", "frontend-browser"
GUIDE = "docs/tasks/frontend-components.md"
PART_BYTES = 128 * 1024 * 1024


def tag(component, version):
    return f"localhost/spt-{component}:{version}"


def payload(component):
    yield "LICENSE"
    yield GUIDE
    yield "docs/tasks/component-setup.md"
    if component == BUILD:
        yield "scripts/frontend_component.py"
        yield "scripts/image_component.py"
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
        return image_component.save(args.engine, name, folder, ROOT / "scripts/spt", args.delivery, PART_BYTES)


def load(args):
    revision, item = image_component.selected(args.launcher, args.root, args.component)
    result = image_component.load(args.engine, tag(args.component, item["version"]), item)
    return {"component": args.component, "revision": revision, **result}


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
    return image_component.run(parser.parse_args(), pack, load)


if __name__ == "__main__":
    raise SystemExit(main())
