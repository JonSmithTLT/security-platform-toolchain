#!/usr/bin/env -S python3.11 -I -B
"""Resolve the Python wheel groups for Rocky Linux 8, or check the committed result without a network.

Each requirements/pyXYZ/GROUP.in becomes GROUP.lock with one name==version pin per package. The ledger
requirements/pyXYZ-wheels.sha256 names the one wheel to install for every pin, with its SHA-256.
The hashes stay out of the locks: a hash there would have to cover every file of a release, while a ledger
row approves exactly one wheel, and the wheel tools already read bare pins and this ledger format.
Each lock header records the SHA-256 of its input and of its ledger rows, so --check finds files that disagree.

The same inputs give the same bytes, because the resolver, the target and the cutoff are fixed below.
Change them here to refresh the locks, then commit the script, the locks and the ledger together.
"""

import argparse
import hashlib
import io
import os
import platform
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path
from zipfile import ZipFile


REQUIREMENTS = Path(__file__).resolve().parents[1] / "requirements"
# The Python releases of Rocky Linux 8. The patch level decides Requires-Python and version markers.
# Give "pip download --python-version" the same full version. A bare 3.11 means 3.11.0, which some pins refuse.
PYTHONS = {"3.11": "3.11.13", "3.12": "3.12.16"}
# Leave at least seven days between a release and its use. Later uploads do not exist for the resolver.
CUTOFF = "2026-12-14T00:00:00Z"
# A security fix can need a later release. Name it here: {"package": ("its own cutoff", "the advisory it fixes")}.
LATER = {}
UV = "0.13.15"
UV_URL = ("https://files.pythonhosted.org/packages/3c/02/3b4eb5ec9e7fa1dc7d195a09e46dbc828ba671f728d7fe257ae6ec77c7b5/"
          f"uv-{UV}-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl")
UV_SHA256 = "58264a947daa2a6da71cd7d63542c0cb3369e70aec905fa13d936d7c67c93b28"
GLIBC = 28
# Best first, in the order of pip on the target. pip compares tags literally, so name every version and alias.
# "pip download --platform" accepts the same tags but ranks manylinux2010 and manylinux1 right after manylinux2014.
ALIASES = {17: ["manylinux2014_x86_64"], 12: ["manylinux2010_x86_64"], 5: ["manylinux1_x86_64"]}
PLATFORMS = [tag for minor in range(GLIBC, 4, -1)
             for tag in (f"manylinux_2_{minor}_x86_64", *ALIASES.get(minor, []))]
GROUP = r"[a-z0-9]+(?:-[a-z0-9]+)*"
# A name, then optional extras, version limits and a marker. uv also obeys options, URLs and paths in an input,
# and those could change the index or allow a source build. uv reads a bare name such as zeta.zip as a path too.
ARCHIVE = r"[\w.-]*\.(whl|zip|tar(\.\w+)?|t[gbxl]z2?)(?![\w.-])"
REQUIREMENT = re.compile(rf"(?!{ARCHIVE})[a-z0-9][\w.-]*(\[[\w., -]+\])?\s*([<>=!~][\w.*+!<>=~, ]*)?"
                         r"(;[\w\s.,<>=!~()'\"]+)?", re.ASCII | re.IGNORECASE)


# The make target covers one Python version only, so a message must not name it.
REFRESH = 'See "Refresh the Python wheel locks" in docs/dependencies.md.'


class Problem(Exception):
    """An input, the resolver or a committed file is wrong."""


def require(condition, message):
    if not condition:
        raise Problem(message)


def decode(data, label):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Problem(f"{label} is not UTF-8: {exc.reason} at byte {exc.start}") from exc


def target_tags(python):
    """Every manylinux and any tag that pip accepts for the target, best first. pip also accepts linux_x86_64."""
    minor = int(python.split(".")[1])
    versions = [f"py3{minor}", "py3", *(f"py3{old}" for old in range(minor - 1, -1, -1))]
    tags = [f"cp3{minor}-{abi}-{name}" for abi in (f"cp3{minor}", "abi3", "none") for name in PLATFORMS]
    tags += [f"cp3{old}-abi3-{name}" for old in range(minor - 1, 1, -1) for name in PLATFORMS]
    tags += [f"{version}-none-{name}" for version in versions for name in PLATFORMS]
    tags += [f"cp3{minor}-none-any", *(f"{version}-none-any" for version in versions)]
    return {tag: rank for rank, tag in enumerate(tags)}


def normal(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def only_lf(text, label):
    """Refuse other line breaks. splitlines() splits at them, but sha256sum and git do not."""
    require(text.splitlines() == text.split("\n")[:-1],
            f"{label}: every line must end with LF and no other line break")
    return text


def normal_version(version):
    """Drop leading zeros: the wheel of release 2015.4.28 can be named 2015.04.28."""
    return re.sub(r"(?<![0-9])0+(?=[0-9])", "", version)


def parse_wheel(filename):
    """Split a wheel filename into its normal name, its version and its tags."""
    parts = filename.removesuffix(".whl").split("-")
    require(filename.endswith(".whl") and len(parts) in (5, 6) and re.fullmatch(r"[\w.+!-]+", filename, re.ASCII),
            f"unexpected wheel name {filename!r}")
    pythons, abis, names = (part.split(".") for part in parts[-3:])
    return normal(parts[0]), parts[1], [f"{py}-{abi}-{name}" for py in pythons for abi in abis for name in names]


def choose(filenames, tags):
    """The wheel that pip takes from one release. A tie means the ledger could not name one exact wheel."""
    ranked = sorted((min(tags[tag] for tag in parse_wheel(name)[2] if tag in tags), name) for name in filenames
                    if any(tag in tags for tag in parse_wheel(name)[2]))
    require(ranked, "no wheel fits the target")
    require(len(ranked) == 1 or ranked[0][0] < ranked[1][0], f"two wheels fit equally well: {ranked[:2]}")
    return ranked[0][1]


def read_pins(text, label):
    pins = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9][a-z0-9.!+]*)", line)
        require(match, f"{label}: expected name==version, found {line!r}")
        require(match[1] not in pins, f"{label}: duplicate pin for {match[1]}")
        require(match[2] == normal_version(match[2]), f"{label}: leading zero in the version of {line}")
        pins[match[1]] = match[2]
    require(pins, f"{label}: no pins")
    return pins


def header(python, group, source):
    later = "".join(f"# {name}: releases before {cutoff}, for {reason}.\n"
                    for name, (cutoff, reason) in sorted(LATER.items()))
    return (f"# Generated by scripts/lock_wheels.py from {group}.in. Do not edit.\n"
            f"# CPython {PYTHONS[python]}, {PLATFORMS[0]}, uv {UV}, releases before {CUTOFF}.\n{later}"
            f"# Input SHA-256: {hashlib.sha256(source).hexdigest()}\n")


def rows_line(rows):
    """The last header line. It ties a lock to the exact wheels and hashes in its ledger rows."""
    return f"# Ledger rows SHA-256: {hashlib.sha256(''.join(rows).encode()).hexdigest()}\n"


def sources(folder):
    """The input of each group as LF bytes, so that a Windows checkout gives the same result."""
    # Name the folder in each message: py311 and py312 hold the same file names.
    groups = {path.stem: path.read_bytes().replace(b"\r\n", b"\n") for path in sorted(folder.glob("*.in"))}
    require(groups, f"no .in files in {folder}")
    for group, source in groups.items():
        label = f"{folder.name}/{group}.in"
        require(re.fullmatch(GROUP, group), f"{label}: use lowercase letters, digits and single hyphens in the name")
        for line in decode(source, label).splitlines():
            line = re.sub(r"(^|\s)#.*", "", line).strip()
            require(not line or REQUIREMENT.fullmatch(line),
                    f"{label}: expected a package name with optional version limits, found {line!r}")
    for path in folder.glob("*.lock"):
        require(path.stem in groups, f"{folder.name}/{path.name} has no {path.stem}.in. Remove the lock.")
    return groups


def ledger_path(folder):
    return folder.with_name(f"{folder.name}-wheels.sha256")


def install_uv(folder):
    with urllib.request.urlopen(UV_URL, timeout=120) as response:
        wheel = response.read()
    require(hashlib.sha256(wheel).hexdigest() == UV_SHA256, f"uv {UV} does not match its pinned SHA-256")
    path = folder / "uv"
    path.write_bytes(ZipFile(io.BytesIO(wheel)).read(f"uv-{UV}.data/scripts/uv"))
    path.chmod(0o700)
    return path


def compile_group(uv, work, python, name, *options):
    command = [
        str(uv), "pip", "compile", "--quiet", "--no-config", "--no-header", "--no-python-downloads",
        "--python", sys.executable, "--default-index", "https://pypi.org/simple",
        # Wheels only, so no package code runs. uv passes over releases without a wheel for the target.
        "--only-binary", ":all:", "--python-platform", f"x86_64-{PLATFORMS[0].removesuffix('_x86_64')}",
        "--python-version", PYTHONS[python], "--exclude-newer", CUTOFF,
        *(f"--exclude-newer-package={package}={cutoff}" for package, (cutoff, _) in sorted(LATER.items())),
        *options, name,
    ]
    # Ignore the sender's uv and pip settings. The work folder holds no earlier lock that uv could prefer.
    env = {"HOME": str(work), "PATH": os.defpath, "UV_CACHE_DIR": str(uv.parent / "cache")}
    try:
        return subprocess.run(command, cwd=work, env=env, check=True, timeout=600, stdin=subprocess.DEVNULL,
                              capture_output=True, encoding="utf-8").stdout
    except subprocess.CalledProcessError as exc:
        raise Problem(f"{name}: uv failed\n{exc.stderr.strip()}") from exc
    except subprocess.TimeoutExpired as exc:
        raise Problem(f"{name}: uv did not finish in {exc.timeout} seconds") from exc


def resolve_group(uv, work, python, group, source):
    """Return the lock text and one ledger row for each pin, sorted by path."""
    (work / f"{group}.in").write_bytes(source)
    lock = compile_group(uv, work, python, f"{group}.in")
    pins = read_pins(lock, group)
    # Ask for the files of exactly these pins. uv lists every wheel that the target can run.
    (work / f"{group}.txt").write_text(lock, encoding="utf-8", newline="\n")
    listed = tomllib.loads(compile_group(uv, work, python, f"{group}.txt", "--no-deps", "--format", "pylock.toml"))
    found = {package["name"]: package for package in listed.get("packages", [])}
    require({name: package["version"] for name, package in found.items()} == pins,
            f"{group}: uv listed wheels for other pins")
    rows = []
    for name, package in found.items():
        files = {wheel["url"].rpartition("/")[2]: wheel["hashes"]["sha256"] for wheel in package.get("wheels", [])}
        try:
            filename = choose(files, target_tags(python))
        except Problem as exc:
            raise Problem(f"{group}: {name}: {exc}") from exc
        rows.append(f"{files[filename]}  {group}/{filename}\n")
    rows.sort(key=lambda row: row[66:])
    return header(python, group, source) + rows_line(rows) + lock, rows


def lock_folder(uv, python, folder):
    outputs, rows, problems = {}, [], []
    for group, source in sources(folder).items():
        with tempfile.TemporaryDirectory(dir=uv.parent) as work:
            try:
                text, group_rows = resolve_group(uv, Path(work), python, group, source)
            except Problem as exc:
                problems.append(str(exc))
                continue
        outputs[folder / f"{group}.lock"] = text
        rows += group_rows
    # Report every failing group, and keep the old files unless all groups resolve.
    require(not problems, "\n".join(problems))
    outputs[ledger_path(folder)] = "".join(sorted(rows, key=lambda row: row[66:]))
    check(python, folder, {path: text.encode("utf-8") for path, text in outputs.items()}.__getitem__)
    for path, text in outputs.items():
        path.write_bytes(text.encode("utf-8"))
    return len(outputs) - 1, len(rows)


def committed(path):
    require(path.is_file(), f"{path.parent.name}/{path.name} is missing. {REFRESH}")
    return path.read_bytes().replace(b"\r\n", b"\n")


def check(python, folder, read=committed):
    """Compare inputs, locks and ledger with each other. This needs no network."""
    tags = target_tags(python)
    pins, recorded = {}, {}
    for group, source in sources(folder).items():
        label = f"{folder.name}/{group}.lock"
        text = only_lf(decode(read(folder / f"{group}.lock"), label), label)
        expected = header(python, group, source)
        require(text.startswith(expected),
                f"{label} is out of date with {group}.in or the settings. {REFRESH}")
        recorded[group] = text[len(expected):].partition("\n")[0] + "\n"
        pins.update({(group, name): version for name, version in read_pins(text, label).items()})
    unused = sorted(name for name in LATER if normal(name) not in {pinned for _, pinned in pins})
    require(not unused, f"LATER names {', '.join(unused)}, but no group in {folder.name} pins it")
    ledger = ledger_path(folder)
    rows = only_lf(decode(read(ledger), ledger.name), ledger.name).splitlines()
    seen = {}
    for row in rows:
        match = re.fullmatch(rf"([0-9a-f]{{64}})  ({GROUP})/([^/]+\.whl)", row)
        require(match, f"{ledger.name}: expected SHA-256 and group/filename.whl, found {row!r}")
        name, version, wheel_tags = parse_wheel(match[3])
        require((match[2], name) not in seen, f"{ledger.name}: two wheels for {match[2]}/{name}")
        require(any(tag in tags for tag in wheel_tags), f"{ledger.name}: {match[3]} does not fit the target")
        seen[match[2], name] = normal_version(version)
    require(rows == sorted(rows, key=lambda row: row[66:]), f"{ledger.name} is not sorted by path")
    different = sorted("/".join(key) for key in pins.keys() | seen.keys() if pins.get(key) != seen.get(key))
    require(not different, f"{ledger.name} and the locks differ for {', '.join(different)}")
    for group, line in recorded.items():
        require(line == rows_line(f"{row}\n" for row in rows if row[66:].startswith(f"{group}/")),
                f"{folder.name}/{group}.lock does not match its rows in {ledger.name}. {REFRESH}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--python", choices=PYTHONS, action="append", required=True,
                        help="Python version of the requirements/py3XX folder; repeat it for a second folder")
    parser.add_argument("--requirements", type=Path, default=REQUIREMENTS, help="folder that holds the py3XX folders")
    parser.add_argument("--check", action="store_true", help="check the committed files offline and write nothing")
    args = parser.parse_args(argv)
    folders = {python: args.requirements / f"py{python.replace('.', '')}" for python in args.python}
    try:
        if args.check:
            for python, folder in folders.items():
                check(python, folder)
                print(f"{folder.name}: inputs, locks and ledger agree")
            return 0
        require(sys.platform == "linux" and platform.machine() in ("x86_64", "amd64"), "use Linux x86-64 to resolve")
        with tempfile.TemporaryDirectory() as temporary:
            uv = install_uv(Path(temporary))
            for python, folder in folders.items():
                groups, wheels = lock_folder(uv, python, folder)
                print(f"{folder.name}: {groups} groups, {wheels} ledger rows")
    except (Problem, OSError) as exc:
        print(f"lock_wheels: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
