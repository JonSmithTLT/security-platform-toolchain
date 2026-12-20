"""Shared Docker archive checks for opt-in, locally selected image components."""

import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

if __package__:
    from . import image_config_id
else:
    import image_config_id


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def setup(launcher, *args):
    proc = subprocess.run([sys.executable, "-I", launcher, *args, "--json"], stdout=subprocess.PIPE)
    reply = json.loads(proc.stdout)
    if reply["status"] != "ok":
        raise Failure(reply["error"]["code"])
    require(proc.returncode == 0, "SETUP_FAILED")
    return reply["result"]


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


def save(engine, name, folder, launcher, delivery, part_bytes, *, expected_image=None):
    """Pack one named archive. When a build receipt exists, recheck its binding after save."""
    archive = folder / "image.tar"
    subprocess.run([engine, "image", "save", "--output", archive, name], check=True)
    if expected_image is not None:
        require(local_image(engine, name) == (name, expected_image), "BUILD_IMAGE_MISMATCH")
    with archive.open("rb") as stream:
        config = image_config_id.identity(stream)
    (folder / "config.id").write_text(config + "\n")
    result = setup(launcher, "pack", folder.parent, delivery, "--part-bytes", str(part_bytes))
    return {**result, "tag": name, "config_id": config, "archive_bytes": archive.stat().st_size}


def selected(launcher, root, component):
    selection = setup(launcher, "status", "--root", root)
    require(component in selection["active"], "INACTIVE_COMPONENT")
    return selection["revision"], selection["active"][component]


def load(engine, name, item):
    folder = Path(item["path"])
    expected = (folder / "config.id").read_text().strip()
    require(image_config_id.DIGEST.fullmatch(expected), "BAD_CONFIG_ID")
    image = local_image(engine, name)
    loaded = image is None
    if loaded:
        subprocess.run([engine, "image", "load", "--input", folder / "image.tar"],
                       stdout=subprocess.DEVNULL, check=True)
        image = local_image(engine, name)
    require(image, "CHECK_LOADED_TAG")
    alias, local = image
    # A local image ID may differ from its content-addressed configuration.
    # Stream the engine's own archive back without storing another tar.
    # Docker can interpret bare 64-character IDs as invalid repository names
    # during save. Keep the algorithm on that engine's immutable reference.
    reference = f"sha256:{local}" if engine == "docker" else local
    with subprocess.Popen([engine, "image", "save", reference], stdout=subprocess.PIPE) as proc:
        with proc.stdout as stream:
            config = image_config_id.identity(stream)
        require(proc.wait() == 0, "SAVE_FAILED")
    require(config == expected, "CONFIG_MISMATCH")
    return {"loaded": loaded, "tag": alias, "image_id": local, "config_id": config,
            "component_sha256": item["sha256"]}


def run(args, pack, load):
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
