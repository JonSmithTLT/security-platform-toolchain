"""Check a trusted local Linux image with disposable private bind mounts."""

import argparse
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


class Failed(Exception):
    """A fixed diagnostic with no mounted content or paths."""


SHELL = r"""
set -eu
umask 077
uid=$(id -u)
gid=$(id -g)
printf '%s %s\n' "$uid" "$gid"
[ "$uid" != 0 ] || exit 20
[ "$(cat /probe-in/sample)" = "private input" ] || exit 21
if [ "$1" = first ]; then
    printf created > /probe-out/sample || exit 22
else
    [ "$(cat /probe-out/sample)" = edited ] || exit 23
    printf reopened > /probe-out/sample || exit 24
fi
"""
DIAGNOSTICS = {
    20: "CONTAINER_ROOT", 21: "INPUT_UNREADABLE", 22: "OUTPUT_UNWRITABLE",
    23: "REOPEN_FAILED", 24: "UPDATE_FAILED",
}


MESSAGES = {
    "INPUT_UNREADABLE": "The container cannot read a private file of yours.",
    "OUTPUT_UNWRITABLE": "The container cannot write into a private folder of yours.",
    "HOST_OWNER_MISMATCH": "A file that the container wrote does not belong to you.",
    "FILE_MODE_MISMATCH": "A file that the container wrote did not keep mode 0600.",
    "REOPEN_FAILED": "The second container cannot read what you changed.",
    "UPDATE_FAILED": "The second container cannot write the file again.",
    "USE_RECEIVING_USER": "Run this as the person who will use the files, not as root.",
    "CONTAINER_ROOT": "The container runs as root. Use a launch without root.",
}
OTHER = "The check could not end. Check the engine, the local image and the folder."


def answer(data=None, code=None, message=None):
    """The one form of every SPT answer, as in commands/answer.py. This file can travel alone."""
    error = {"code": code, "message": message or MESSAGES.get(code, OTHER), "retry": "no"} if code else None
    return {"schema": "spt.answer/1", "data_schema": "spt.file-access/1", "status": "error" if code else "ok",
            "gaps": [], "next": None, "data": data, "error": error}


def identity(engine, mode):
    if mode == "image":
        return [], None
    if mode == "mapped":
        if engine != "podman":
            raise Failed("MAPPING_REQUIRES_PODMAN")
        return ["--userns=keep-id:uid=1001,gid=1001"], (1001, 1001)
    uid, gid = os.getuid(), os.getgid()
    flags = ["--userns=keep-id"] if engine == "podman" else []
    return [*flags, f"--user={uid}:{gid}"], (uid, gid)


def check_file(path, expected):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise Failed("UNEXPECTED_OUTPUT")
    if (info.st_uid, info.st_gid) != (os.getuid(), os.getgid()):
        raise Failed("HOST_OWNER_MISMATCH")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise Failed("FILE_MODE_MISMATCH")
    if info.st_size != len(expected) or path.read_bytes() != expected:
        raise Failed("CONTENT_MISMATCH")


def check(engine, image, mode, parent, details):
    if os.getuid() == 0:
        raise Failed("USE_RECEIVING_USER")
    if not image or image.startswith("-") or any(ch.isspace() for ch in image):
        raise Failed("INVALID_IMAGE")
    flags, expected = identity(engine, mode)
    parent = parent.resolve(strict=True)
    if ":" in str(parent) or not parent.is_dir():
        raise Failed("INVALID_PARENT")
    with tempfile.TemporaryDirectory(prefix="spt-access-", dir=parent) as temporary:
        root = Path(temporary)
        source, output = root / "input", root / "output"
        source.mkdir(mode=0o700)
        output.mkdir(mode=0o700)
        sample = source / "sample"
        sample.write_bytes(b"private input")
        sample.chmod(0o600)
        result = output / "sample"
        command = [
            engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", *flags,
            "-v", f"{source}:/probe-in:ro,Z", "-v", f"{output}:/probe-out:rw,Z",
            "--entrypoint", "/bin/sh", image, "-c", SHELL, "probe",
        ]
        observed = None
        for step, content in [("first", b"created"), ("second", b"reopened")]:
            proc = subprocess.run([*command, step], capture_output=True, timeout=60)
            match = re.fullmatch(rb"([0-9]{1,10}) ([0-9]{1,10})\n", proc.stdout)
            if not match:
                raise Failed("CHECK_RUNTIME_IMAGE_AND_SHELL")
            pair = (int(match[1]), int(match[2]))
            details.update(container_uid=pair[0], container_gid=pair[1])
            if proc.returncode:
                raise Failed(DIAGNOSTICS.get(proc.returncode, "CONTAINER_FAILED"))
            if (expected is not None and expected != pair) or (observed is not None and pair != observed):
                raise Failed("CONTAINER_ID_MISMATCH")
            observed = pair
            check_file(result, content)
            if step == "first":
                result.write_bytes(b"edited")
        result.unlink()
        if sample.read_bytes() != b"private input":
            raise Failed("INPUT_CHANGED")
    return {**details, "owner_matches": True, "reopened": True, "deleted": True, "file_mode": "0600"}


# This file also travels alone, without command_help.py.
ME = f"python3.12 {shlex.quote(sys.argv[0])}"
CALL = f"{ME} --engine docker --mode host --parent . registry.internal/security-platform/spt-tools-base:latest"


class Parser(argparse.ArgumentParser):
    """Wrong options give a program an answer too, as in commands/answer.py."""

    def error(self, message):
        self.print_usage(sys.stderr)
        # argparse misses a required option first, also if it is there and mistyped.
        wrong = [word.partition("=")[0] for word in sys.argv if word.startswith("--") and word.partition("=")[0] not in self._option_string_actions]
        text = f"{self.prog}: {f'there is no option {wrong[0]}' if wrong else message}. This works: {CALL}"
        print(text, file=sys.stderr)
        print(json.dumps(answer(code="INVALID_ARGUMENTS", message=text)))
        self.exit(2)


def main():
    parser = Parser(
        prog=ME, allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Shows whether a container can read and write a folder of yours, and whose files come out.\n\n"
                    f"Most often\n  Try the folder that you are in, as your own user:\n    {CALL}",
        epilog="Guide: docs/tasks/linux-container-access.md in SPT's folder\nNext:  With owner_matches, reopened and deleted true, start your job with the same user.")
    parser.add_argument("--engine", choices=("docker", "podman"), required=True, help="the program that starts containers here")
    parser.add_argument("--mode", choices=("image", "mapped", "host"), required=True,
                        help="the user in the container: host is you, image is the one of the image, mapped makes that one you (Podman)")
    parser.add_argument("--parent", type=Path, required=True, help="existing directory on the receiving filesystem")
    parser.add_argument("image", help="trusted local image with /bin/sh, id and cat")
    args = parser.parse_args()
    details = dict(engine=args.engine, mode=args.mode, host_uid=os.getuid(), host_gid=os.getgid())
    try:
        result = check(args.engine, args.image, args.mode, args.parent, details)
    except Failed as exc:
        code = str(exc)
    except subprocess.TimeoutExpired:
        code = "CONTAINER_TIMEOUT"
    except (OSError, RuntimeError):
        code = "CHECK_ENGINE_AND_HOST_PATH"
    else:
        print(json.dumps(answer(result)))
        return 0
    print(json.dumps(answer(details, code)))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
