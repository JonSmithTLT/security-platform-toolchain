"""Put another Ghidra into a finished reader image, from a package that the user has. Nothing is downloaded.

scripts/replace_ghidra.py runs this as root inside `docker build`, on top of an existing reader image. The package is a
zip or tar of an unpacked Ghidra, or its folder, also one with plugins that somebody added. Its checksum is only
recorded, because such a package has none to compare with.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import zlib
from pathlib import Path
from zipfile import BadZipFile, ZipFile, is_zipfile

from . import profile, runtime


# The SHA-256 of official releases, only to say what the package is. Another one is as welcome.
OFFICIAL = {
    "99d45035bdcc3d6627e7b1232b7b379905a9fad76c772c920602e2b5d8b2dac2": "11.3.2",
    "b22a8baebb14339f19903c54363ba7e01781930cc43ab430539aabce0d58547a": "11.4.3",
    "af43e8cfb2fa4490cf6020c3a2bde25c159d83f45236a0542688a024e8fc1941": "12.0",
    "c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120": "12.0.4",
    "aa5cbcbbf48f41ca185fce900e19592f1ade4cd5994eb6e0ede468dac8a6f302": "12.1",
    "b62e81a0390618466c019c60d8c2f796ced2509c4c1aea4a37644a77272cf99d": "12.1.2",
    "93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54": "12.1.3",
    "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db": "12.1.4",
    "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67": "12.2",
}
MARK = "Ghidra/application.properties"
# What a package must have, or no part of the reader can start.
NEEDED = (MARK, "support/analyzeHeadless", "support/launch.sh", *(f"Ghidra/{group}" for group in profile.GROUPS))
# Only a plugin has this file. The modules of Ghidra itself have none.
PLUGIN = "extension.properties"
DECOMPILER = "Ghidra/Features/Decompiler/os/linux_x86_64/decompile"


def say(text):
    print(f"SPT: {text}", flush=True)


def percent(done, total, told):
    """Say every tenth of the work once."""
    now = 10 * done // max(total, 1) * 10
    if now > told:
        say(f"Unpacking {now}%")
    return max(now, told)


def unpack(source, target):
    """Write the package below target, and never outside it."""
    target.mkdir()
    if source.is_dir():
        shutil.copytree(source, target / "ghidra", symlinks=True)
        return
    told = 0
    # First, because a tar with a zip near its end also looks like a zip.
    if tarfile.is_tarfile(source):
        with tarfile.open(source) as archive:
            archive.extractall(target, filter="data")
        return
    profile.require(is_zipfile(source), "the file is not a whole zip or tar archive. Was all of it copied?")
    try:
        with ZipFile(source) as archive:
            entries = archive.infolist()
            total, done = sum(entry.file_size for entry in entries), 0
            for entry in entries:
                # Some Windows programs write backslashes, which the format does not allow.
                entry.filename = entry.filename.replace("\\", "/")
                path = Path(archive.extract(entry, target))
                if entry.external_attr >> 16 & 0o111 and path.is_file():
                    path.chmod(0o755)
                done += entry.file_size
                told = percent(done, total, told)
    except NotImplementedError:
        raise profile.Incompatible("the zip uses a compression that Python cannot read. Unpack it, and give the folder, "
                                   "or zip it again as a normal zip") from None
    except RuntimeError:
        raise profile.Incompatible("the zip has a password. Unpack it, and give the folder") from None


def inner_package(folder):
    """The Ghidra package inside the package, when somebody zipped it once more. None when there is not exactly one."""
    found = [path for depth in range(3) for path in folder.glob("*/" * depth + "*.zip")
             if "ghidra" in path.name.lower() and path.is_file()]
    return found[0] if len(found) == 1 else None


def find_home(folder):
    """Return the one Ghidra in the package, however many folders it is in."""
    homes = sorted({path.parents[1] for depth in range(4) for path in folder.glob("*/" * depth + MARK)})
    profile.require(homes, f"there is no Ghidra in the package: no folder with {MARK}")
    profile.require(len(homes) == 1, "more than one Ghidra in the package: "
                    + ", ".join(str(home.relative_to(folder)) for home in homes))
    for name in NEEDED:
        profile.require((homes[0] / name).exists(), f"the package has no {name}, so it is not a whole Ghidra")
    return homes[0]


def programs(home):
    """Make programs executable. A package made on Windows does not say which files are."""
    for path in (home, *home.rglob("*")):
        if path.is_symlink():
            continue
        if path.is_dir():
            path.chmod(0o755)
            continue
        with path.open("rb") as stream:
            start = stream.read(4)
        runs = start[:2] == b"#!" or start == b"\x7fELF" or bool(path.stat().st_mode & 0o111)
        path.chmod(0o755 if runs else 0o644)


def plugins(home):
    """The plugins that are installed in the package, with the Ghidra version that each names."""
    found = []
    for path in sorted((home / "Ghidra").glob(f"*/*/{PLUGIN}")):
        values = dict(line.split("=", 1) for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                      if "=" in line and not line.startswith("#"))
        found.append({"name": path.parent.name, "made_for": values.get("version", "").strip()[:40],
                      "folder": path.parent.relative_to(home).as_posix()})
    return found


def decompiler_problem(home):
    """Why this Linux cannot start the decompiler, or None. Some releases are built for a newer Linux."""
    path = home / DECOMPILER
    if not path.is_file():
        return "it is not in the package"
    # It ends by itself, because there is nothing to read.
    try:
        done = subprocess.run([str(path)], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                              timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return "this Linux cannot start it"
    wanted = sorted(set(re.findall(r"version `(GLIBC_[0-9.]+)' not found", done.stderr)))
    if wanted:
        return f"it needs a newer Linux than Rocky 8 ({', '.join(wanted)})"
    return "this Linux cannot start it" if done.returncode in (126, 127) else None


def warnings(app, extension, java, config, home, added):
    """What can go wrong with this Ghidra. Nothing here stops the replacement."""
    found = []
    if extension["version"] != app["application.version"]:
        found.append(f"SPT's own part for agents was made for Ghidra {extension['version']}. Whether it works with {app['application.version']} "
                     "was tried just now, and the lines above say so.")
    most = app.get("application.java.max")
    if most and java > int(most):
        found.append(f"Ghidra {app['application.version']} is meant for Java {most} or older. This image has Java {java}.")
    release = tuple(map(int, re.findall(r"\d+", app["application.version"])[:2]))
    if release < (12, 1):
        found.append("With a Ghidra before 12.1, the agents' tool field_accesses does not find the functions that reach a "
                     "struct through a typed pointer. It then says that the answer is unknown. An export has them.")
    if release < (12, 2):
        found.append("A Ghidra before 12.2 does not check who the Ghidra Server is, unless the login has the server's "
                     "certificate (ca.crt).")
    problem = decompiler_problem(home)
    if problem:
        found.append(f"The decompiler of this Ghidra does not start here: {problem}. There will be no C code.")
    for plugin in added:
        if plugin["made_for"] != app["application.version"]:
            found.append(f"The plugin {plugin['name']} was made for {plugin['made_for'] or 'an unknown version'}, "
                         f"not {app['application.version']}.")
    return found


def install(source, without_plugins=False, opt=Path("/opt")):
    config = profile.load(profile.DEFAULT)
    checksum = None if source.is_dir() else profile.digest(source)
    say(f"SHA-256 {checksum}" if checksum else "The package is a folder, so it has no checksum")
    fresh = opt / "ghidra-new"
    unpack(source, fresh)
    inner = None if any(fresh.glob(f"**/{MARK}")) else inner_package(fresh)
    if inner:
        say(f"The package holds {inner.name}, so taking that")
        unpack(inner, opt / "ghidra-inner")
        shutil.rmtree(fresh)
        (opt / "ghidra-inner").rename(fresh)
    home = find_home(fresh)
    app = profile.properties((home / MARK).read_bytes())
    version = profile.clean_version(app["application.version"])
    say(f"Found Ghidra {version}")
    java = int(profile.properties((opt / "jdk/release").read_bytes())["JAVA_VERSION"].split(".")[0])
    least = max(int(app["application.java.min"]), int(app["application.java.compiler"]))
    profile.require(java >= least, f"Ghidra {version} needs Java {least}, and this image has Java {java}, so it cannot start")

    added, left_out = plugins(home), []
    if without_plugins:
        for plugin in added:
            shutil.rmtree(home / plugin["folder"])
        added, left_out = [], added
    say("Setting which files are programs")
    programs(home)
    extension = profile.properties((opt / "extension.properties").read_bytes())
    before = config["ghidra"]["version"]
    build = hashlib.sha256()
    for part in (runtime.build_id(), checksum or tree_digest(home), str(without_plugins)):
        build.update(part.encode() + b"\0")
    config["ghidra"] = {"version": version, "date": app["application.build.date.short"],
                        "sha256": checksum or tree_digest(home)}
    record = {"was": before, "sha256": checksum, "official_release": OFFICIAL.get(checksum), "plugins": added,
              "left_out": left_out, "warnings": warnings(app, extension, java, config, home, added)}

    shutil.rmtree(opt / "ghidra")
    home.rename(opt / "ghidra")
    shutil.rmtree(fresh, ignore_errors=True)
    # The image must say which Ghidra it has. Its new identity keeps an export of the old one from going on with this one.
    for path, text in ((profile.DEFAULT, json.dumps(config, sort_keys=True, indent=2) + "\n"),
                       (profile.ROOT / "reader-build.sha256", build.hexdigest() + "\n"),
                       (runtime.REPLACED, json.dumps(record, sort_keys=True, indent=2) + "\n")):
        path.write_text(text, encoding="utf-8")
        path.chmod(0o644)
    # Refuse a version or date that the rest of the reader cannot read back.
    profile.load(profile.DEFAULT)
    say("Ghidra is in place")


def tree_digest(home):
    """One checksum for all files of a folder."""
    total = hashlib.sha256()
    for path in sorted(home.rglob("*")):
        if path.is_file() and not path.is_symlink():
            total.update(path.relative_to(home).as_posix().encode() + b"\0" + bytes.fromhex(profile.digest(path)))
    return total.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--without-plugins", action="store_true")
    args = parser.parse_args()
    os.umask(0o022)
    try:
        install(args.package, args.without_plugins)
    except KeyError as exc:
        say(f"STOPPED: the package's {MARK} has no {exc.args[0]}")
        return 1
    except (OSError, ValueError, BadZipFile, tarfile.TarError, EOFError, zlib.error) as exc:
        say(f"STOPPED: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
