#!/usr/bin/env -S python3.12 -I -B
"""Put your own Ghidra into the SPT image: `spt replace-ghidra PACKAGE`. Nothing is downloaded.

PACKAGE is a zip or tar of Ghidra, or its unpacked folder, also with plugins added. The result is a new image next to
the one you have. It is tried on a small program, and what does not work is told, not hidden and not a reason to stop.
docs/tasks/ghidra-replace.md is the guide.
"""

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import threading
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import terminal_ui as ui  # noqa: E402

READER = "registry.internal/security-platform/spt-ghidra-reader"
RECIPE = ROOT / "images/ghidra-reader/Dockerfile.replace"
PYTHON = "/opt/reader/bin/python"
SAID = re.compile(r"SPT: (.*)")


class Problem(Exception):
    """A message for the person."""


def user():
    """The reader refuses root, so with sudo the image's own user runs it."""
    return ["--user", f"{os.getuid()}:{os.getgid()}"] if os.getuid() else []


def docker(*command, **options):
    return subprocess.run(["docker", *command], capture_output=True, text=True, **options)


def last(text):
    return "\n".join(text.strip().splitlines()[-15:])


def check(image, package):
    if not package.exists():
        raise Problem(f"There is no file or folder {package}")
    if package.is_file() and package.stat().st_size == 0:
        raise Problem(f"{package} is empty")
    try:
        with os.scandir(package) if package.is_dir() else open(package, "rb"):
            pass
    except PermissionError:
        raise Problem(f"You may not read {package}") from None
    try:
        known = docker("image", "inspect", image)
    except FileNotFoundError:
        raise Problem("Docker is not installed") from None
    if known.returncode:
        if "such image" in known.stderr.lower() or "not found" in known.stderr.lower():
            raise Problem(f"There is no image {image} on this machine. Load it first, or name the one you have with --image.")
        raise Problem(f"Docker does not answer:\n{last(known.stderr)}")
    if docker("run", "--rm", "--pull=never", "--network=none", "--entrypoint", "test", image, "-f",
              "/opt/spt/commands/ghidra_reader/replace.py").returncode:
        raise Problem(f"{image} is from before this command. Load the image of this SPT version.")


class Counted:
    """The pipe to Docker, which tells how much of the package has gone through."""

    def __init__(self, stream, total, tell):
        self.stream, self.total, self.tell, self.sent = stream, total, tell, 0

    def write(self, data):
        self.stream.write(data)
        self.sent += len(data)
        self.tell(f"Giving Docker the package, {min(100 * self.sent // max(self.total, 1), 100)}%")
        return len(data)


def size(package):
    if package.is_file():
        return package.stat().st_size
    return sum(path.lstat().st_size for path in package.rglob("*") if not path.is_dir())


def send(package, stream, tell):
    """Write what the build needs as one tar, so that the package is not copied on this disk first."""
    with tarfile.open(fileobj=Counted(stream, size(package), tell), mode="w|") as context:
        recipe = tarfile.TarInfo("Dockerfile")
        content = RECIPE.read_bytes()
        recipe.size = len(content)
        context.addfile(recipe, io.BytesIO(content))
        context.add(package.resolve(), "package")


def build(image, package, without_plugins, work):
    """Build the new image and return its temporary name."""
    name = f"localhost/spt-ghidra-replaced:{uuid.uuid4().hex[:12]}"
    command = ["docker", "build", "--progress=plain", "--network=none", "--pull=false", "--build-arg", f"READER={image}",
               *(["--build-arg", "WITHOUT_PLUGINS=yes"] if without_plugins else []), "--tag", name, "-"]
    lines = []
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        def read():
            for line in io.TextIOWrapper(child.stdout, encoding="utf-8", errors="replace"):
                lines.append(line)
                said = SAID.search(line)
                if said:
                    work.text = said[1]

        reading = threading.Thread(target=read)
        reading.start()
        try:
            send(package, child.stdin, lambda text: setattr(work, "text", text))
            child.stdin.close()
        except BrokenPipeError:
            pass
        except BaseException:
            child.kill()
            raise
        finally:
            reading.join()
    if child.returncode:
        text = "".join(lines)
        stopped = re.search(r"SPT: STOPPED: (.*)", text)
        raise Problem(stopped[1] if stopped else f"Docker could not build the image:\n{last(text)}")
    return name


def try_out(name, work):
    """Run each part of the new image, and return what worked."""
    command = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", *user(), "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g",
               "--entrypoint", PYTHON, name,
               "-B", "-m", "commands.ghidra_reader.try_out"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
        for line in child.stderr:
            work.text = line.strip()
        answer = child.stdout.read()
    try:
        return json.loads(answer)["parts"]
    except ValueError:
        raise Problem("The new image could not be tried. Is there enough memory? It needs about 2 GB.") from None


def doctor(name):
    done = docker("run", "--rm", "--pull=never", "--network=none", "--read-only", "--tmpfs", "/tmp:rw,exec,size=512m",
                  *user(), name, "doctor")
    try:
        return json.loads(done.stdout)["result"] or {}
    except ValueError:
        return {}


def works(parts):
    return all(part["works"] for part in parts)


def make(image, package, without_plugins, temporary):
    """Build an image and try it. Return its name, what it says about itself, and what each part did."""
    with ui.Progress("Build without plugins" if without_plugins else "Build the image") as work:
        name = build(image, package, without_plugins, work)
        temporary.append(name)
    work.result(True)
    result = doctor(name)
    if "replaced" not in result:
        raise Problem("The new image does not start.")
    with ui.Progress("Try each part") as work:
        parts = try_out(name, work)
    work.result(works(parts), "" if works(parts) else "a part does not work")
    return name, result, parts


def show(result, parts, left_out):
    replaced = result["replaced"]
    ui.heading(f"Ghidra {result['ghidra']} is in a new image")
    official = replaced["official_release"]
    ui.box([("Package", f"the official release {official}" if official else
             "not an official release that SPT knows, which is normal for one that somebody packed again"),
            ("Before", f"Ghidra {replaced['was']}"),
            ("Plugins", ", ".join(f"{plugin['name']} (for Ghidra {plugin['made_for'] or 'unknown'})"
                                  for plugin in replaced["plugins"]) or "none")])
    print()
    for part in parts:
        ui.note("good" if part["works"] else "bad", part["text"] + ("" if part["works"] else f": {part['problem']}"))
    for warning in replaced["warnings"]:
        ui.note("warn", warning)
    if left_out:
        ui.note("warn", f"Without the plugins {', '.join(left_out)}, because not every part worked with them.")
    ui.note("dim", "Not tried: your Ghidra Server.")
    if replaced["sha256"]:
        ui.note("dim", f"SHA-256 of the package:\n    {replaced['sha256']}")


def advise(image, name, before):
    print()
    ui.note("dim", f"Nothing uses the new image yet. To make it the one that all SPT commands use:\n"
                   f"    docker tag {image} {before}\n    docker tag {name} {image}\n"
                   f"To go back:\n    docker tag {before} {image}\n"
                   "Then the always-running servers take it when you run your mcp-servers/setup.py command again.")


def main():
    parser = argparse.ArgumentParser(prog="spt replace-ghidra", description=__doc__.split("\n\n")[0],
                                     epilog="Exit code 0: everything works. 3: the image is there, but a part of it does not "
                                            "work. 1: there is no new image.")
    parser.add_argument("package", type=Path, help="zip or tar of Ghidra, or its unpacked folder")
    parser.add_argument("--image", default=f"{READER}:latest", help="SPT image to start from (default: %(default)s)")
    parser.add_argument("--without-plugins", action="store_true", help="leave out plugins that were added to the package")
    parser.add_argument("--json", action="store_true", help="print the result as JSON, and the progress on stderr")
    args = parser.parse_args()
    out = sys.stdout
    if args.json:
        sys.stdout = sys.stderr
    temporary = []
    try:
        package = args.package.expanduser()
        check(args.image, package)
        ui.heading(f"Putting {package.name} into the SPT image")
        built, result, parts = make(args.image, package, args.without_plugins, temporary)
        left_out = []
        if not works(parts) and result["replaced"]["plugins"]:
            ui.note("warn", "The package has plugins, and one of them can be the reason. Trying it without them.")
            again = make(args.image, package, True, temporary)
            if sum(part["works"] for part in again[2]) > sum(part["works"] for part in parts):
                left_out = [plugin["name"] for plugin in result["replaced"]["plugins"]]
                built, result, parts = again
        name = f"{READER}:ghidra-{result['ghidra']}"
        if docker("tag", built, name).returncode:
            raise Problem(f"Docker could not name the image {name}")
        show(result, parts, left_out)
        advise(args.image, name, f"{READER}:before-ghidra-{result['ghidra']}")
        if args.json:
            print(json.dumps({"status": "ok" if works(parts) else "partial", "image": name, "ghidra": result["ghidra"],
                              **result["replaced"], "left_out": left_out, "parts": parts}), file=out)
        return 0 if works(parts) else 3
    except Problem as exc:
        print()
        ui.note("bad", f"{exc}\nNo new image was made. The one you have is as it was.")
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}), file=out)
        return 1
    except KeyboardInterrupt:
        print("\nStopped. The image you have is as it was.")
        return 130
    finally:
        for name in temporary:
            docker("image", "rm", name)


if __name__ == "__main__":
    raise SystemExit(main())
