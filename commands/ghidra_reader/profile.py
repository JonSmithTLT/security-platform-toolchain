"""Plan, acquire or verify an isolated headless reader profile on Linux x86-64."""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from datetime import datetime
from pathlib import Path
from zipfile import BadZipFile, ZipFile


ROOT = Path(__file__).resolve().parents[2]
DEFAULT = ROOT / "catalog/versions/ghidra-reader.json"
MAIN_CLASS = "com.xebyte.headless.GhidraMCPHeadlessServer"
GROUPS = ("Framework", "Features", "Processors")
DIGEST = r"[0-9a-f]{64}"
RELEASE = r"[0-9]+(?:\.[0-9]+){1,2}"
# In an image whose Ghidra was replaced. commands/ghidra_reader/replace.py writes the file.
REPLACED = "ghidra-replaced.json"
# A team can give its own build of Ghidra a longer name, such as "12.2-our team (3)".
REPLACED_RELEASE = RELEASE + r"(?:-[A-Za-z0-9.]{1,40})?"


class Incompatible(ValueError):
    """An input was missing, ambiguous or outside the declared profile."""


def require(condition, reason):
    if not condition:
        raise Incompatible(reason)


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate key")
        result[name] = value
    return result


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fields(value, expected):
    require(isinstance(value, dict) and value.keys() == expected.keys(), "unexpected profile fields")
    for key, pattern in expected.items():
        require(isinstance(value[key], str) and re.fullmatch(pattern, value[key]), f"invalid {key}")


def load(path):
    config = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    require(isinstance(config, dict) and set(config) == {"format", "ghidra", "temurin", "mcp", "python"}
            and config["format"] == "spt.ghidra-reader/1", "unknown profile")
    release = REPLACED_RELEASE if (ROOT / REPLACED).is_file() else RELEASE
    fields(config["ghidra"], {"version": release, "date": r"[0-9]{8}", "sha256": DIGEST})
    datetime.strptime(config["ghidra"]["date"], "%Y%m%d")
    fields(config["temurin"], {"version": r"[1-9][0-9](?:\.[0-9]+){0,3}\+[0-9]+", "sha256": DIGEST})
    fields(config["mcp"], {"version": RELEASE, "extension_sha256": DIGEST, "jar_sha256": DIGEST})
    fields(config["python"], {
        "version": r"3\.11(?:\.[0-9]+)?",
        "image": r"docker\.io/library/(?:rockylinux:8\.10|python)@sha256:" + DIGEST,
        "lock_sha256": DIGEST,
    })
    return config


def python_matches(actual: str, expected: str) -> bool:
    if expected == "3.11":
        return bool(re.fullmatch(r"3\.11\.[0-9]+", actual))
    return actual == expected


def uses_rocky_base(config) -> bool:
    return config["python"]["image"].startswith("docker.io/library/rockylinux:")


def profile_id(config):
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def lock_path(config):
    return ROOT / "requirements/ghidra/cp311" / f"bridge-{config['mcp']['version']}.lock"


def pins(config):
    path = lock_path(config)
    require(digest(path) == config["python"]["lock_sha256"], "bridge lock digest mismatch")
    packages = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9][a-zA-Z0-9.]*) --hash=sha256:(" + DIGEST + ")", line)
        require(match and match[1] not in packages, "expected one hashed pin per package")
        packages[match[1]] = (match[2], match[3])
    require(packages.get("ghidra-mcp-bridge", (None,))[0] == config["mcp"]["version"],
            "bridge and extension versions differ")
    return packages


def assets(config):
    ghidra, jdk, mcp = (config[k] for k in ("ghidra", "temurin", "mcp"))
    version, java, bridge = ghidra["version"], jdk["version"], mcp["version"]
    feature = java.partition("+")[0].split(".")[0]
    gh = f"https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_{version}_build"
    temurin = f"https://github.com/adoptium/temurin{feature}-binaries/releases/download/jdk-{java.replace('+', '%2B')}"
    plugin = f"https://github.com/bethington/ghidra-mcp/releases/download/v{bridge}"
    return {
        "ghidra": (f"{gh}/ghidra_{version}_PUBLIC_{ghidra['date']}.zip", ghidra["sha256"]),
        "jdk": (f"{temurin}/OpenJDK{feature}U-jdk_x64_linux_hotspot_{java.replace('+', '_')}.tar.gz", jdk["sha256"]),
        "extension": (f"{plugin}/GhidraMCP-{bridge}.zip", mcp["extension_sha256"]),
        "bridge": (f"{plugin}/ghidra_mcp_bridge-{bridge}-py3-none-any.whl", pins(config)["ghidra-mcp-bridge"][1]),
    }


def paths(config, directory):
    return {key: directory / ("wheels" if key == "bridge" else "") / url.rsplit("/", 1)[1]
            for key, (url, _) in assets(config).items()}


def properties(raw):
    lines = raw.decode("utf-8").splitlines()
    return unique((key, value.strip().strip('"')) for line in lines
                  if "=" in line and not line.startswith("#") for key, value in [line.split("=", 1)])


def clean_version(text):
    """The version of a replaced Ghidra in the characters that a file name and an image tag may have."""
    found = re.match(RELEASE, text)
    require(found, f"{text[:40]!r} is not a Ghidra version")
    rest = re.sub(r"[^A-Za-z0-9.]+", ".", text[found.end():]).strip(".")[:40].strip(".")
    return found[0] + (f"-{rest}" if rest else "")


def java_compatibility(config, app, release, extension, *, replaced=False):
    ghidra, jdk = config["ghidra"], config["temurin"]
    version = app["application.version"]
    require((clean_version(version) if replaced else version) == ghidra["version"]
            and app["application.build.date.short"] == ghidra["date"], "Ghidra version or build date mismatch")
    require(release["IMPLEMENTOR_VERSION"] == "Temurin-" + jdk["version"]
            and release["OS_ARCH"] == "x86_64" and release["OS_NAME"] == "Linux", "JDK release mismatch")
    major = int(release["JAVA_VERSION"].split(".")[0])
    require(release["JAVA_VERSION"] == jdk["version"].partition("+")[0], "JDK version mismatch")
    minimum = max(int(app["application.java.min"]), int(app["application.java.compiler"]))
    maximum = app.get("application.java.max")
    require(major >= minimum and (replaced or not maximum or major <= int(maximum)), "JDK outside Ghidra requirements")
    require(extension["name"] == "GhidraMCP" and (replaced or extension["version"] == ghidra["version"]),
            "extension targets a different Ghidra release")
    return major


def verify_wheels(config, directory):
    expected = pins(config)
    for wheel in directory.iterdir():
        parts = wheel.name.split("-")
        name = parts[0].replace("_", "-")
        require(wheel.is_file() and not wheel.is_symlink() and wheel.suffix == ".whl"
                and len(parts) >= 5 and name in expected, "unexpected wheel")
        version, sha = expected.pop(name)
        require(parts[1] == version and digest(wheel) == sha, f"wrong wheel for {name}")
    require(not expected, "incomplete wheel directory")


def verify(config, directory):
    files = paths(config, directory)
    for key, (_, sha) in assets(config).items():
        item = files[key]
        require(item.is_file() and not item.is_symlink() and digest(item) == sha, f"{key} digest mismatch")
    verify_wheels(config, directory / "wheels")
    with ZipFile(files["ghidra"]) as archive:
        home = f"ghidra_{config['ghidra']['version']}_PUBLIC"
        app = properties(archive.read(home + "/Ghidra/application.properties"))
    with tarfile.open(files["jdk"], "r:gz") as archive:
        root = "jdk-" + config["temurin"]["version"]
        release = properties(archive.extractfile(root + "/release").read())
        for tool in ("java", "javac", "jar"):
            entry = archive.getmember(root + "/bin/" + tool)
            require(entry.isfile() and entry.mode & 0o111, f"missing JDK tool {tool}")
    with ZipFile(files["extension"]) as archive:
        extension = properties(archive.read("GhidraMCP/extension.properties"))
        jar = archive.read(f"GhidraMCP/lib/GhidraMCP-{config['mcp']['version']}.jar")
    major = java_compatibility(config, app, release, extension)
    require(hashlib.sha256(jar).hexdigest() == config["mcp"]["jar_sha256"], "JAR digest mismatch")
    with ZipFile(io.BytesIO(jar)) as archive:
        bytecode = archive.read(MAIN_CLASS.replace(".", "/") + ".class")
    require(len(bytecode) >= 8 and bytecode[:4] == b"\xca\xfe\xba\xbe"
            and bytecode[4:6] != b"\xff\xff" and 45 <= int.from_bytes(bytecode[6:8], "big") <= major + 44,
            "incompatible headless entry point")
    return files


def fetch(config, directory):
    """Acquire only the selected files. Leave existing input sets untouched."""
    require(sys.version_info[:2] == (3, 11) and sys.platform == "linux" and os.uname().machine == "x86_64",
            "fetch requires Linux x86-64 CPython 3.11")
    from common import host_pip  # Not at the top: the image has this file without `common`.
    require(not directory.exists() and not directory.is_symlink(), "choose a new directory")
    with tempfile.TemporaryDirectory(dir=directory.parent) as work:
        stage = Path(work) / "assets"
        (stage / "wheels").mkdir(parents=True)
        files = paths(config, stage)
        for key, (url, sha) in assets(config).items():
            with urllib.request.urlopen(url, timeout=120) as response, files[key].open("xb") as stream:
                shutil.copyfileobj(response, stream)
            require(digest(files[key]) == sha, f"{key} digest mismatch")
        deps = Path(work) / "dependencies.txt"
        deps.write_text("".join(f"{name}=={version} --hash=sha256:{sha}\n"
                                for name, (version, sha) in pins(config).items()
                                if name != "ghidra-mcp-bridge"), encoding="utf-8")
        subprocess.run([
            host_pip.python(Path(work) / "python"), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
            "--no-cache-dir", "download", "--require-hashes", "--no-deps", "--only-binary=:all:",
            "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux_2_17_x86_64",
            "-r", str(deps), "-d", str(stage / "wheels"),
        ], check=True, stdout=sys.stderr)
        verify(config, stage)
        stage.rename(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, default=DEFAULT)
    parser.add_argument("action", choices=["plan", "fetch", "check"])
    parser.add_argument("directory", type=Path, nargs="?")
    args = parser.parse_args()
    if (args.action == "plan") != (args.directory is None):
        parser.error("only fetch and check require a directory")
    try:
        config = load(args.profile)
        inputs = assets(config)
        if args.action == "fetch":
            fetch(config, args.directory)
        elif args.action == "check":
            verify(config, args.directory)
        print(json.dumps({
            "action": args.action, "profile_sha256": profile_id(config),
            "image": config["python"]["image"], "wheel_count": len(pins(config)),
            "artifacts": {key: {"url": url, "sha256": sha} for key, (url, sha) in inputs.items()},
        }, indent=2))
    except (OSError, KeyError, ValueError, BadZipFile, tarfile.TarError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Profile check failed: {exc}\n")


if __name__ == "__main__":
    main()
