#!/usr/bin/env -S python3.12 -I -B
"""Pack the current SPT images, tools and rebuild inputs into one folder for a machine without internet.

Run it on a connected Linux x86-64 machine with Docker, from a clean checkout. The folder holds a guide, one check
and load script, and archives that can travel alone. docs/tasks/testing-pack.md is the guide.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
import contextlib
from datetime import datetime, timezone
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile


ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "registry.internal/security-platform"
GUIDE = "docs/tasks/testing-pack.md"
RECEIVER = "scripts/testing-pack-receive.sh"
VERSIONS = "scripts/spt_version.py"
DATA = "data/vulnerability-data"
SHARED_BYTES = 1_000_000  # a smaller layer that images share is not worth a file of its own
AT_ONCE = 3  # steps that need nothing of each other. A compiler or packer in one of them can use every CPU by itself
UNFINISHED = ".spt-pack-"  # and the version: the folder of a pack that is being made
SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
# What the images start from. Built first and only once, or those that start from the same one would share no layers.
BASES = ("tools-base", "compilers", "node")
RECIPE = "images/{}/Dockerfile"
# Name: (Make target, or "reader", and what it is for).
IMAGES = {
    "native-rocky8": ("make native-rocky8", "Build, test and check C and C++, compile fuzz builds"),
    "qa-native": ("make qa-native", "Fuzz a program with AFL++ or libFuzzer, triage and replay"),
    "qa-protocol": ("make qa-protocol", "Fuzz a network protocol"),
    "ghidra-reader": ("reader", "Read and export Ghidra programs"),
    "search": ("make search", "The always-running MCP servers"),
    "scanners": ("make scanners", "Find secrets and known vulnerabilities, list packages"),
    "frontend": ("make frontend", "Build a web frontend, and test it in Chromium and Firefox"),
    "tools-base": ("make tools-base", "The base of every image. Only to rebuild the search image, or to build your own on it"),
    "compilers": ("make compilers", "Only to rebuild native-rocky8 and qa-native"),
}
# The names that an image had before. They lead to it until SPT 3: the pack names them, and the one who receives it gets them too.
OLD_NAMES = {"frontend": ("frontend-node-toolchain", "frontend-browser")}
# Packages for a project image, beyond those of the build images. A site mirror has them all. Without one, only these
# can be installed.
EXTRA_RPMS = """
    autoconf automake bison bzip2-devel check-devel libcmocka-devel expat-devel flex git-core libcurl-devel
    libevent-devel libtool libuuid-devel libxml2-devel libxslt lz4-devel make ncurses-devel openssl openssl-devel
    patch pcre2-devel perl-interpreter pkgconf-pkg-config python3.12-devel python3.12-pip readline-devel rsync
    sqlite-devel systemd-devel unzip wget which xz-devel zip zlib-devel
""".split()
# What the recipes of native-rocky8 and qa-native install and remove again.
BUILD_RPMS = "findutils gcc-plugin-devel gcc-toolset-16-gcc-plugin-devel llvm llvm-devel make".split()
HOST_RPMS = """
    containerd.io docker-buildx-plugin docker-ce docker-ce-cli docker-compose-plugin git-core jq make
    python3.12 python3.12-pip
""".split()
# What preparing these archives leaves in the work folder when it fails halfway.
SCRATCH = {"tools": ("repository.git", "wheels", "reporting", "helper", "packaging.txt"), "rebuild": ("rebuild-in",),
           "host-setup": ("host-in",)}
DOCKER_REPO = "https://download.docker.com/linux/rhel"
FETCH_RPMS = r"""
set -euo pipefail
kind=$1 owner=$2
shift 2
# Also after a failure, so that the next run may delete what is left.
trap 'chown -R "$owner" /out' EXIT
# The mirrors do not all have the same versions, and an image can have one that the next mirror lacks. The main server
# has every one.
sed -i -E \
    's|^mirrorlist=|#&|; s|^#baseurl=http://dl.rockylinux.org/[$]contentdir/|baseurl=https://dl.rockylinux.org/pub/rocky/|' \
    /etc/yum.repos.d/Rocky-*.repo
dnf -y -q install dnf-plugins-core createrepo_c
options=(--enablerepo=powertools)
rpm -qa --qf '%{NAME}\n' | { grep -vx gpg-pubkey || true; } | sort -u > /tmp/installed
if [[ $kind == host ]]; then
    curl -fsS --retry 3 -o /out/docker.asc "$DOCKER_REPO/gpg"
    rpm --import /out/docker.asc
    printf '[docker]\nname=Docker\nbaseurl=%s/8/x86_64/stable\ngpgkey=file:///out/docker.asc\n' "$DOCKER_REPO" \
        > /etc/yum.repos.d/docker.repo
    # A new package can need a newer version of one that a minimal machine has, and that one takes others along.
    mapfile -t installed < /tmp/installed
    set -- "$@" "${installed[@]}"
fi
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial
mkdir /out/packages
cd /out/packages
# exact: the versions that the images have, without looking for what they need, because the lists are complete.
if [[ -s /in/exact ]]; then
    mapfile -t exact < /in/exact
    dnf -q "${options[@]}" download "${exact[@]}"
fi
dnf -q "${options[@]}" --setopt=install_weak_deps=False download --resolve --alldeps --arch=x86_64,noarch "$@"
if [[ $kind == host ]]; then
    dnf -y -q "${options[@]}" --installroot=/tmp/empty --releasever=8 --setopt=reposdir=/etc/yum.repos.d \
        --setopt=install_weak_deps=False --exclude='*firmware*,kernel*,microcode_ctl,python3-perf' \
        install --downloadonly --downloaddir="$PWD" --skip-broken @core
fi
rpm --checksig -- *.rpm > /tmp/signatures
if grep -v ': digests signatures OK$' /tmp/signatures; then echo "These packages have no valid signature." >&2; exit 1; fi
createrepo_c -q .
# clang and llvm come from a module. Without its metadata dnf refuses them.
modifyrepo_c --mdtype=modules /var/cache/dnf/appstream-*/repodata/*-modules.yaml.* repodata > /dev/null
"""


class Problem(Exception):
    """A message for the person who makes the pack."""


STEP = threading.local()  # its `name`, in a step that runs beside others


class Stopped(Exception):
    """Another step failed, so this one ends between two of its parts."""


def say(text):
    print(f"==> {text}\n", end="", flush=True)


def run(*command, **options):
    command = [str(part) for part in command]
    if getattr(STEP, "name", None):
        done = run_beside(command, **options)
    else:
        done = subprocess.run(command, cwd=ROOT, **options)
    if done.returncode:
        raise Problem(f"This command failed with {done.returncode}: {' '.join(command[:6])}")
    return done


def run_beside(command, stdout=subprocess.STDOUT, text=False):
    """Run a command with the name of its step before each line that it says, because the lines of several steps mix."""
    with tempfile.TemporaryFile() as kept:
        # What the caller wants is kept in a file, or a full pipe of one kind would hold up the other.
        target = {subprocess.PIPE: kept, subprocess.STDOUT: subprocess.PIPE}.get(stdout, stdout)
        with subprocess.Popen(command, cwd=ROOT, stdout=target, stderr=subprocess.STDOUT if stdout == subprocess.STDOUT else subprocess.PIPE) as done:
            for line in done.stdout or done.stderr:
                print(f"{STEP.name}: {line.decode(errors='replace').rstrip()}\n", end="", flush=True)
        kept.seek(0)
        said = kept.read() if stdout == subprocess.PIPE else None
    return subprocess.CompletedProcess(command, done.returncode, said.decode() if text and said is not None else said)


def side_by_side(steps):
    """Do steps that need nothing of each other, {name: action}, several at a time. Returns {name: result}.

    After a failure no other one starts. Those that run may end, because the next run then need not do them again.
    """
    results, failures = {}, []

    def one(name, action):
        if failures:
            return
        STEP.name, STEP.failures = name, failures
        try:
            results[name] = action()
        except Stopped:
            pass
        except Exception as exc:
            failures.append(exc)
            say(f"{exc}\n==> No other step starts. Those that run may end")

    with ThreadPoolExecutor(AT_ONCE) as pool:
        try:
            wait([pool.submit(one, name, action) for name, action in steps.items()])
        except BaseException as exc:  # Ctrl+C reaches the commands too
            failures.append(exc)
            say("Stopping. No other step starts")
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    if failures:
        raise failures[0]
    return results


def output(*command):
    return run(*command, stdout=subprocess.PIPE, text=True).stdout.strip()


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def argument(recipe, name):
    """The value of a build argument that a recipe pins."""
    found = re.findall(rf"^ARG {name}=(\S+)$", (ROOT / recipe).read_text(encoding="utf-8"), re.MULTILINE)
    if len(found) != 1:
        raise Problem(f"{recipe} does not set {name} once.")
    return found[0]


def rocky_image():
    """Rocky's own image, which spt-tools-base starts from."""
    found, = re.findall(r"^FROM (docker\.io/library/rockylinux:\S+) AS updated$",
                        (ROOT / RECIPE.format("tools-base")).read_text(encoding="utf-8"), re.MULTILINE)
    return found


def tag(name, version):
    return f"{REGISTRY}/spt-{name}:{version}"


def fetch_aflpp(folder):
    pins = [tuple(argument(RECIPE.format(image), name) for name in ("AFLPP_COMMIT", "AFLPP_SHA256"))
            for image in ("qa-native", "native-rocky8")]
    commit, expected = pins[0]
    if pins[1] != pins[0]:
        raise Problem("The two recipes with AFL++ pin different versions.")
    folder.mkdir()
    target = folder / "aflpp.tar.gz"
    run("curl", "-fsSL", "--retry", "3", "-o", target, f"https://github.com/AFLplusplus/AFLplusplus/archive/{commit}.tar.gz")
    if digest(target) != expected:
        raise Problem("The AFL++ archive does not have the pinned SHA-256.")


def build_reader(version, work):
    """Build the Ghidra reader on spt-tools-base. Its downloads go to the folder `work` and are removed again."""
    assets = work / "reader-assets"
    # The reader's wheels are for Python 3.12, and pip picks them with the Python that runs it.
    run("python3.12", "-B", "-m", "commands.ghidra_reader.profile", "fetch", assets, stdout=subprocess.DEVNULL)
    built = output("python3.12", "-B", "-m", "commands.ghidra_reader.build", "--engine", "docker",
                   "--base-image", tag("tools-base", version), "--spt-version", version, assets)
    run("docker", "tag", json.loads(built)["tag"], tag("ghidra-reader", version))
    shutil.rmtree(assets)


class Steps:
    """The parts of a pack that are finished, so that a run after a failure does not make them again.

    Each finished step has a file in the folder `done`, with what the step returned.
    """

    def __init__(self, folder):
        self.folder = folder
        folder.mkdir(exist_ok=True)

    def run(self, name, action, *leftovers, still_there=lambda result: True):
        """Do a step, or return the result of the earlier run that did it. `leftovers` is what a failed one can leave."""
        done = self.folder / f"{name}.json"
        if done.is_file():
            result = json.loads(done.read_text(encoding="utf-8"))
            if still_there(result):
                say(f"Finished before: {name}")
                return result
            done.unlink()
        if getattr(STEP, "failures", None):
            raise Stopped
        for path in leftovers:
            for item in path.parent.glob(path.name):
                try:
                    shutil.rmtree(item) if item.is_dir() else item.unlink()
                except PermissionError as exc:
                    raise Problem(f"{item} is left of a run that was killed, and you may not delete it. "
                                  "Delete it with sudo, then run this again.") from exc
        result = action()
        write_whole(done, json.dumps(result))
        return result


def write_whole(path, text):
    partial = path.with_name(f"{path.name}.partial")
    partial.write_text(text, encoding="utf-8")
    partial.replace(path)


def image_ids(names, version):
    return {name: output("docker", "image", "inspect", "--format", "{{.Id}}", tag(name, version)) for name in names}


def build_images(version, work, aflpp, steps):
    """Build every image under the pack's own version, so that an old local image cannot get in.

    Without the build cache, because a cached step has the packages of the day it first ran.
    """
    def there(ids):
        try:
            return image_ids(ids, version) == ids
        except Problem:  # somebody removed it
            return False

    def make_image(*targets, old=()):
        # -o: make does not build the bases again, so that all images start from the same ones.
        run("make", "--no-print-directory", *(word for name in old for word in ("-o", name)), *targets,
            f"REGISTRY={REGISTRY}", f"TAG={version}", f"AFLPP_SOURCE={aflpp}", "FRONTEND_ENGINE=docker", "BROWSERS=yes", "NO_CACHE=1")

    def bases():
        say(f"Building {', '.join(BASES)}")
        make_image(*BASES)
        return image_ids(BASES, version)

    def one(name, how):
        say(f"Building {name}")
        if how == "reader":
            build_reader(version, work)
        else:
            make_image(how.removeprefix("make "), old=BASES)
        # With the bases: an image goes with exactly those that it was built on.
        return image_ids([*BASES, name], version)

    run("docker", "pull", "--quiet", rocky_image())
    # Fetching the npm packages builds Node and its base too. Before the bases of the pack, it can't replace them.
    make_image("frontend-npm-cache")
    steps.run("build-bases", bases, still_there=there)
    side_by_side({name: lambda name=name, how=how: steps.run(
        f"build-{name}", lambda: one(name, how), *([work / "reader-assets"] if how == "reader" else []), still_there=there)
        for name, (how, _) in IMAGES.items() if name not in BASES})


@contextlib.contextmanager
def packed(target, split):
    """A stream to write to. It becomes one gzip file, or .part-NNN files of at most `split` bytes."""
    target.parent.mkdir(parents=True, exist_ok=True)
    packer = shutil.which("pigz") or "gzip"
    names = f"{target}.part-"
    with subprocess.Popen([packer, "-n"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as gzipped, \
            subprocess.Popen(["split", "-b", str(split), "-d", "-a", "3", "-", names], stdin=gzipped.stdout) as parts:
        gzipped.stdout.close()
        try:
            yield gzipped.stdin
        except BrokenPipeError as exc:
            raise Problem(f"Writing {target.name} failed. Is the disk full?") from exc
        finally:
            with contextlib.suppress(BrokenPipeError):
                gzipped.stdin.close()  # also after an error, or split would wait forever
    if gzipped.returncode or parts.returncode:
        raise Problem(f"Writing {target.name} failed.")
    parts = sorted(target.parent.glob(f"{target.name}.part-*"))
    if len(parts) == 1:
        parts[0].rename(target)


def save(stream_command, target, split):
    with packed(target, split) as stream:
        run(*stream_command, stdout=stream)


def save_folder(folder, target, split):
    save(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "-c", "-C", folder.parent, folder.name],
         target, split)


def add_members(stream, archive, members):
    """Copy these files of a tar to a stream, without the zeros that end a tar."""
    for member in members:
        stream.write(member.tobuf(tarfile.GNU_FORMAT))
        if member.isfile():
            shutil.copyfileobj(archive.extractfile(member), stream, 1 << 20)
            stream.write(bytes(-member.size % tarfile.BLOCKSIZE))


def split_image(saved, layers, users, known, images, split):
    """Write one image from its `docker image save` file: what only it has, and the layers that others have too.

    `layers` is its list of layers, and `users` says which images have each. `known` has the archives of shared layers
    that earlier images wrote: {archive: {"users": [...], "layers": {layer: its path in the tar}}}. An archive of
    shared layers has no end mark, so `cat shared-1.tar.gz NAME.tar.gz` is one gzip file with the tar that Docker saved.
    Returns the archives that this image needs, and those that it wrote.
    """
    name = saved.stem
    with tarfile.open(saved) as archive:
        members = {member.name: member for member in archive}
        paths = json.load(archive.extractfile("manifest.json"))[0]["Layers"]
        if len(paths) != len(layers):
            raise Problem(f"Docker saved {name} with {len(paths)} layers, and it has {len(layers)}.")
        groups = {}
        for layer, path in zip(layers, paths):
            # Every image of a group has all its layers, because the group is the images that have them. A path that is
            # not a digest can mean another file in another image.
            if len(users[layer]) > 1 and path.startswith("blobs/sha256/"):
                groups.setdefault(tuple(users[layer]), {})[layer] = path
        needs, wrote, elsewhere = [], {}, set()
        for group, found in groups.items():
            same = [title for title, one in known.items() if one["users"] == list(group)]
            if same:
                # An engine can compress the same layer twice, to different files. Then this image keeps its own.
                if known[same[0]]["layers"] != found:
                    continue
                title = same[0]
            else:
                distinct = dict.fromkeys(found.values())
                if sum(members[path].size for path in distinct) < SHARED_BYTES:
                    continue
                title = f"shared-{len(known) + len(wrote) + 1}"
                with packed(images / f"{title}.tar.gz", split) as stream:
                    add_members(stream, archive, [members[path] for path in distinct])
                wrote[title] = {"users": list(group), "layers": found}
            needs.append(title)
            elsewhere.update(found.values())
        with packed(images / f"{name}.tar.gz", split) as stream:
            add_members(stream, archive, [member for path, member in members.items() if path not in elsewhere])
            stream.write(bytes(tarfile.RECORDSIZE))
    return needs, wrote


def save_images(version, pack, work, split, steps):
    """Write images/NAME.tar.gz for each image, and each layer that several images share only once."""
    shown = {}
    for name in IMAGES:
        shown[name] = json.loads(output("docker", "image", "inspect", tag(name, version)))[0]
    ids = {name: image["Id"] for name, image in shown.items()}
    users = {}
    for name, image in shown.items():
        for layer in dict.fromkeys(image["RootFS"]["Layers"]):
            users.setdefault(layer, []).append(name)
    known, scratch = {}, work / "save"

    def one(name):
        say(f"Saving {name}")
        full = tag(name, version)
        # What a run that stopped here left of the shared archives. The finished ones are in `known`.
        for path in (pack / "images").glob("shared-*"):
            if path.name.split(".")[0] not in known:
                path.unlink()
        scratch.mkdir()
        saved = scratch / f"{name}.tar"
        run("docker", "image", "save", "-o", saved, full)
        layers = shown[name]["RootFS"]["Layers"]
        needs, wrote = split_image(saved, layers, users, known, pack / "images", split)
        shutil.rmtree(scratch)
        # The layer list is the same in every image store. The image ID is not.
        listed = hashlib.sha256("\n".join(layers).encode() + b"\n").hexdigest()
        return {"row": f"{name}\t{full}\t{listed}\t{' '.join(needs)}\t{' '.join(OLD_NAMES.get(name, ()))}\n", "images": ids, "wrote": wrote}

    rows = []
    for name in IMAGES:
        # Another image can change what is shared, so a saved one is good only with exactly the same others.
        done = steps.run(f"save-{name}", lambda name=name: one(name), pack / f"images/{name}.tar.gz*", scratch,
                         still_there=lambda saved: saved["images"] == ids)
        known.update(done["wrote"])
        rows.append(done["row"])
    (pack / "images.tsv").write_text("".join(rows), encoding="utf-8")


def needed(pack):
    """The archives in images/ that each image of a pack needs: its own, and those that it shares with others."""
    rows = [line.split("\t") for line in (pack / "images.tsv").read_text(encoding="utf-8").splitlines()]
    # A pack of before the shared archives has three columns.
    return {row[0]: [*(row[3].split() if len(row) > 3 else []), row[0]] for row in rows}


def findings(matches):
    """One row for each vulnerability of a package. No descriptions: those quote the exploits that alarm antivirus."""
    rows = {(match["vulnerability"]["severity"], match["vulnerability"]["id"], match["artifact"]["name"],
             match["artifact"]["version"], ", ".join(match["vulnerability"]["fix"]["versions"])) for match in matches}
    return sorted(rows, key=lambda row: (SEVERITIES.index(row[0]) if row[0] in SEVERITIES else len(SEVERITIES), row))


def reports(version, pack, work, grype_db):
    """What is in each image, and its known vulnerabilities. They inform: a finding does not stop the pack."""
    folder, scratch = pack / "reports", work / "scan"
    folder.mkdir()
    (scratch / "grype-db").mkdir(parents=True)

    def scanner(*command, **options):
        return run("docker", "run", "--rm", "--network=none", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                   "-v", f"{scratch}:/scan", "-v", f"{scratch / 'grype-db'}:/grype-db",
                   *(["-v", f"{grype_db}:/in:ro"] if grype_db else []), "--entrypoint", command[0],
                   tag("scanners", version), *command[1:], **options)

    built = None
    if grype_db:
        scanner("import-grype-db", "/in", stdout=subprocess.DEVNULL)
        built = json.loads((grype_db / "grype-db-manifest.json").read_text(encoding="utf-8"))["built"][:10]
    summary = []
    for name in IMAGES:
        say(f"Listing the packages of {name}")
        run("docker", "image", "save", "-o", scratch / "image.tar", tag(name, version))
        scanner("syft", "docker-archive:/scan/image.tar", "-o", "syft-json=/scan/packages.json")
        (scratch / "image.tar").unlink()
        packages = (scratch / "packages.json").read_bytes()
        count = len(json.loads(packages)["artifacts"])
        if not count:
            raise Problem(f"Syft found no packages in {name}.")
        (folder / f"{name}.packages.json.gz").write_bytes(gzip.compress(packages, mtime=0))
        row = [name, count]
        if built:
            scanner("grype", "sbom:/scan/packages.json", "-o", "json=/scan/found.json")
            rows = findings(json.loads((scratch / "found.json").read_bytes())["matches"])
            (folder / f"{name}.vulnerabilities.tsv").write_text(
                "".join("\t".join(line) + "\n" for line in
                        [("severity", "id", "package", "installed", "fixed in"), *rows]), encoding="utf-8")
            counts = Counter(row[0] for row in rows)
            row += [counts["Critical"], counts["High"], len(rows) - counts["Critical"] - counts["High"],
                    sum(row[0] in ("Critical", "High") and row[4] != "" for row in rows)]
        summary.append(row)
    shutil.rmtree(scratch)
    heads = ["Image", "Packages", *(["Critical", "High", "Lower or unknown", "Critical or high with a fix"] if built else [])]
    text = [f"# What is in the images of {version}\n",
            "`NAME.packages.json.gz` lists the packages that Syft found in the image, in Syft's own JSON.",
            *([f"`NAME.vulnerabilities.tsv` lists what Grype knew about them on {built}, the date of its database.",
               "The database changes every day, so these lists age. `docs/tasks/vulnerability-check.md` in the repository",
               "shows how to check a package list again with a newer database.\n",
               "The numbers below count its rows: one for each package that a vulnerability is in, so one CVE can count",
               "several times. Many have no fix yet. A row says that the package has a known vulnerability,",
               "and not that the image can be attacked with it.\n"] if built else
              ["The pack was made without the Grype database, so there is no list of known vulnerabilities.\n"]),
            "| " + " | ".join(heads) + " |", "|---" + "|---:" * (len(heads) - 1) + "|",
            *("| " + " | ".join(map(str, row)) + " |" for row in summary), ""]
    (folder / "README.md").write_text("\n".join(text), encoding="utf-8")
    return built


def fetch_rpms(kind, folder, work, names, exact=()):
    """Download signed packages with everything they need, as a repository that dnf can read from a folder."""
    folder.mkdir()
    given = work / f"{kind}-in"
    given.mkdir()
    (given / "exact").write_text("".join(f"{name}\n" for name in sorted(exact)), encoding="utf-8")
    run("docker", "run", "--rm", "-i", "-e", f"DOCKER_REPO={DOCKER_REPO}", "-v", f"{folder}:/out", "-v", f"{given}:/in:ro",
        rocky_image(), "bash", "-c", FETCH_RPMS, "fetch", kind,
        f"{os.getuid()}:{os.getgid()}", *names)


def search_wheels():
    """The folder that `make search` fetched."""
    version = digest(ROOT / "requirements/py312-wheels.sha256")[:16]
    return ROOT / f"data-bundles/sources/python-wheels/search-{version}/core-python"


def rebuild_inputs(version, folder, work, aflpp, extra):
    folder.mkdir()
    shutil.copytree(aflpp, folder / "aflpp-source")
    shutil.copytree(search_wheels(), folder / "search-wheels")

    def listed(name, title):
        return set(output("docker", "run", "--rm", "--network=none", "--entrypoint", "cat", tag(name, version),
                          f"/opt/spt/{title}-rpms.txt").splitlines())

    # The rebuild starts from the compilers image, so what that has is not needed again.
    exact = (listed("native-rocky8", "native") | listed("qa-native", "qa-native")) - listed("compilers", "compilers")
    fetch_rpms("rebuild", folder / "site-repos", work, [*BUILD_RPMS, *EXTRA_RPMS, *extra], exact)
    # The recipes mount this folder at /run/site-repos.
    (folder / "site-repos/spt.repo").write_text(
        "[spt-pack]\nname=Packages of the SPT pack\nbaseurl=file:///run/site-repos/packages\n"
        "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial\n", encoding="utf-8")


def tools(version, folder, work):
    """The whole repository with its history, and the file jobs with their installer and receipt."""
    folder.mkdir()
    # A bundle names a branch. Make it in a copy, because this checkout can have a branch of that name.
    copy, branch = work / "repository.git", "refs/heads/spt-testing-pack"
    run("git", "clone", "--quiet", "--bare", "--shared", ROOT, copy)
    run("git", "-C", copy, "update-ref", "--no-deref", branch, output("git", "rev-parse", "HEAD"))
    run("git", "-C", copy, "bundle", "create", "--quiet", folder / "spt.bundle", branch)
    wheels, profile = work / "wheels", work / "reporting"
    wheels.mkdir()
    shutil.copytree(search_wheels(), wheels / "core-python")
    helper = work / "helper"
    run(sys.executable, "-m", "venv", helper)
    wanted = [line for line in (ROOT / ".github/ci/requirements.txt").read_text(encoding="utf-8").splitlines()
              if line.startswith("packaging==")]
    (work / "packaging.txt").write_text("\n".join(wanted) + "\n", encoding="utf-8")
    python = helper / "bin/python"
    run(python, "-m", "pip", "--quiet", "--disable-pip-version-check", "install", "--require-hashes", "--no-deps",
        "--only-binary=:all:", "-r", work / "packaging.txt")
    made = json.loads(output(python, "-I", "-B", "scripts/wheel_profile.py", "assemble", "reporting", wheels, profile,
                             "--checksums", "requirements/py312-wheels.sha256"))
    jobs = [name for name, role in json.loads((ROOT / "catalog/file-jobs.json").read_text(encoding="utf-8"))["roles"].items()
            if role.get("commands")]
    receipt = output(python, "-I", "-B", "scripts/file_job_pack.py", "--profile", profile, "--manifest-sha256",
                     made["manifest_sha256"], "--delivery", folder / "file-jobs", "--select", *jobs)
    (folder / "file-jobs-receipt.json").write_text(receipt + "\n", encoding="utf-8")
    shutil.copyfile(ROOT / "LICENSE", folder / "LICENSE")


def check_osv(folder):
    """The data can be from an older fetch script, which only warned about a download that failed."""
    lists = [folder / name for name in ("ecosystems.selected.txt", "ecosystems.txt") if (folder / name).is_file()]
    if not lists:
        raise Problem(f"{folder} has no list of ecosystems. Fetch it again.")
    names = [name for name in lists[0].read_text(encoding="utf-8").splitlines() if name]
    missing = [name for name in names if not zipfile.is_zipfile(folder / "osv-scanner" / name / "all.zip")]
    if missing or not names:
        raise Problem(f"{folder} has no data for: {', '.join(missing) or 'any ecosystem'}. Fetch it again.")


def check_grype(folder):
    """The scan of the images comes after all the slow steps, and Grype refuses a database older than 90 days."""
    try:
        built = datetime.fromisoformat(json.loads((folder / "grype-db-manifest.json").read_text(encoding="utf-8"))["built"])
        age = (datetime.now(timezone.utc) - built).days
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Problem(f"{folder} has no manifest with the date of the database. Fetch it again.") from exc
    if age >= 90:
        raise Problem(f"The database in {folder} is {age} days old. Fetch it again.")


def check_data(source, names):
    for name in names:
        if not (source / name).is_dir():
            raise Problem(f"There is no {source / name}. Fetch it first, or leave {name} out of --data.")
        if name == "osv":
            check_osv(source / name)
        if name == "grype-db":
            check_grype(source / name)


def data_part(pack, work, source, names, split):
    folder = work / "vulnerability-data"
    folder.mkdir()
    for name in names:
        shutil.copytree(source / name, folder / name)
    save_folder(folder, pack / f"{DATA}.tar.gz", split)
    listed = "".join(f"{digest(path)}  {path.relative_to(folder)}\n" for path in sorted(folder.rglob("*")) if path.is_file())
    (pack / "data/FILES.sha256").write_text(listed, encoding="utf-8")


def size(paths):
    total = sum(path.stat().st_size for path in paths)
    return f"{total / 1e9:.2f} GB" if total >= 1e9 else f"{total / 1e6:.0f} MB"


def kind(version):
    """What a version is, in words. One like 1.0.0-rc.1 belongs to a page on GitHub."""
    number = re.fullmatch(r"\d+\.\d+\.\d+(-rc\.\d+)?", version)
    if not number:
        return "Testing build. This is not a release"
    return f"{'Release candidate' if number[1] else 'Release'} {version}"


def listing(names):
    return " and ".join(filter(None, [", ".join(names[:-1]), names[-1]]))


def contents(version, commit, pack, data, scanned):
    """CONTENTS.md: what is in this pack, and how large each archive is."""
    def files(archive):
        return [*pack.glob(f"{archive}.tar.gz"), *pack.glob(f"{archive}.tar.gz.part-*")]

    needs = needed(pack)
    shared = {}
    for name, archives in needs.items():
        for archive in archives[:-1]:
            shared.setdefault(archive, []).append(name)
    rows = [(f"images/{name}", f"{purpose}{f'. Also needs {listing(needs[name][:-1])}' if needs[name][:-1] else ''}")
            for name, (_, purpose) in IMAGES.items()]
    rows += [(f"images/{archive}", f"What {'all images' if len(names) == len(needs) else listing(names)} have in common")
             for archive, names in shared.items()]
    rows += [("other/tools", "The SPT repository with its guides, and the file jobs"),
             ("other/rebuild", "Packages, AFL++ source and wheels to rebuild images without internet"),
             ("other/host-setup", "Docker, Python 3.12, Git, jq and make for a Rocky 8 machine that lacks them")]
    if data:
        rows.append((DATA, "Vulnerability data: " + ", ".join(data)))
    text = [f"# Contents of {version}\n", f"{kind(version)}.\n",
            f"SPT commit `{commit}`, packed {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC.\n",
            "| Archive | Size | Files | What it is for |", "|---|---:|---:|---|"]
    for archive, purpose in rows:
        found = files(archive)
        if not found:
            raise Problem(f"The pack has no {archive}. Delete {pack.parent} and start from zero.")
        text.append(f"| `{archive}` | {size(found)} | {len(found)} | {purpose} |")
    everything = [path for path in pack.rglob("*") if path.is_file() and path.name not in ("CONTENTS.md", "SHA256SUMS")]
    text.append(f"| **Everything** | **{size(everything)}** | **{len(everything)}** | |\n")
    text += ["## Images\n", "`spt-pack.sh load` also gives each one the tag `latest`.\n",
             *(f"- `{tag(name, version)}`" + (f", also as {listing([f'`spt-{old}`' for old in OLD_NAMES[name]])}, its names before 2.2.1" if name in OLD_NAMES else "")
               for name in IMAGES), "",
             "`reports/README.md` counts the packages of each image" +
             (f", and its known vulnerabilities as of {scanned}." if scanned else
              ". The pack was made without the Grype database, so the images were not scanned."), ""]
    (pack / "CONTENTS.md").write_text("\n".join(text), encoding="utf-8")


def checksums(pack):
    rows = [f"{digest(path)}  {path.relative_to(pack)}\n" for path in sorted(pack.rglob("*"))
            if path.is_file() and path.name != "SHA256SUMS"]
    (pack / "SHA256SUMS").write_text("".join(rows), encoding="utf-8")
    return digest(pack / "SHA256SUMS")


def bytes_of(value):
    found = re.fullmatch(r"([1-9]\d*)([MG]?)", value)
    if not found:
        raise argparse.ArgumentTypeError(f"{value!r} is no size. Give bytes, or a number with M or G, such as 1900M")
    return int(found[1]) * {"": 1, "M": 1 << 20, "G": 1 << 30}[found[2]]


def make(args):
    if output("git", "status", "--porcelain"):
        raise Problem("The checkout has changes that are not committed. Pack a clean checkout.")
    if output("git", "rev-parse", "--is-shallow-repository") != "false":
        raise Problem("The checkout has only a part of the history, so nobody could clone it from the pack. "
                      "Run git fetch --unshallow.")
    for tool in ("docker", "python3.12", "curl", "make", "split", "tar"):
        if not shutil.which(tool):
            raise Problem(f"{tool} is missing.")
    commit = output("git", "rev-parse", "HEAD")
    parent = args.output.resolve()
    parent.mkdir(parents=True, exist_ok=True)
    version = args.version or unfinished(parent, commit) or f"testing-{datetime.now(timezone.utc):%Y%m%d}-{commit[:7]}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,99}", version):
        raise Problem("Use small letters, digits, dots and dashes in --version.")
    final = parent / f"spt-{version}"
    if final.exists():
        raise Problem(f"{final} exists already. Move it away or give another --version.")
    work = parent / f"{UNFINISHED}{version}"
    work.mkdir(exist_ok=True)
    with (work / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Problem(f"Another run is making this pack in {work}.") from exc
        # First of all, because a folder is easily forgotten, and fetching it again changes the inputs.
        check_data(args.data_dir.resolve(), args.data)
        if grype_database(args):
            check_grype(grype_database(args))
        check_inputs(work, args, commit)
        try:
            total = fill(args, version, commit, work)
        except BaseException:
            print(f"The finished parts stay in {work}, and the images in Docker. The same command goes on from there. "
                  "To start from zero, delete that folder first.", file=sys.stderr)
            raise
        # First the notes: without its pack, a folder must not say that every step is finished.
        shutil.rmtree(work / "done")
        (work / "pack").rename(final)
        shutil.rmtree(work)
    print((final / "CONTENTS.md").read_text(encoding="utf-8"))
    print(f"The pack is in {final}\nSHA-256 of its SHA256SUMS, to send separately: {total}")


def unfinished(parent, commit):
    """The version of a pack of this commit that a run began and did not end, perhaps yesterday."""
    found = sorted(parent.glob(f"{UNFINISHED}testing-????????-{commit[:7]}"))
    return found[-1].name.removeprefix(UNFINISHED) if found else None


def grype_database(args):
    """The database that scans the images. It is used when it was fetched, also when it does not go into the pack."""
    database = args.data_dir.resolve() / "grype-db"
    return database if database.is_dir() else None


def check_inputs(work, args, commit):
    """Parts of different commits, options or data must not come together in one pack."""
    data = args.data_dir.resolve()
    inputs = {"commit": commit, "split": args.split, "extra_rpm": args.extra_rpm, "data": {
        name: [[str(path.relative_to(data)), path.stat().st_size, path.stat().st_mtime_ns]
               for path in sorted((data / name).rglob("*")) if path.is_file()]
        for name in dict.fromkeys([*args.data, *(["grype-db"] if grype_database(args) else [])])}}
    noted = work / "inputs.json"
    if not noted.is_file() or not list((work / "done").glob("*.json")):
        # Nothing of a step that failed may stay, because this run may leave that step out.
        if (work / "pack").exists():
            shutil.rmtree(work / "pack")
        write_whole(noted, json.dumps(inputs))
        return
    before = json.loads(noted.read_text(encoding="utf-8"))
    changed = [name for name, value in inputs.items() if before.get(name) != value]
    if changed:
        raise Problem(f"{work} has parts of a pack that was begun with other values ({', '.join(changed)}). "
                      "Delete that folder to start from zero, or give another --version.")


def fill(args, version, commit, work):
    """Do every step that no earlier run finished. Returns the checksum of the pack."""
    steps = Steps(work / "done")
    pack, aflpp = work / "pack", work / "aflpp-source"
    pack.mkdir(exist_ok=True)
    steps.run("aflpp-source", lambda: fetch_aflpp(aflpp), aflpp)
    build_images(version, work, aflpp, steps)
    # What is made from the images goes with exactly these. Somebody can remove one between two runs.
    ids = image_ids(IMAGES, version)

    def same(made):
        return made == ids

    def pack_folder(name, prepare):
        def action():
            say(f"Packing {name}")
            prepare(work / name)
            save_folder(work / name, pack / f"other/{name}.tar.gz", args.split)
            shutil.rmtree(work / name)
            return ids

        return lambda: steps.run(f"pack-{name}", action, work / name, pack / f"other/{name}.tar.gz*",
                                 *(work / left for left in SCRATCH[name]), still_there=same)

    def pack_data():
        say("Packing the vulnerability data")
        data_part(pack, work, args.data_dir.resolve(), args.data, args.split)
        shutil.rmtree(work / "vulnerability-data")

    def scan():
        return {"images": ids, "scanned": reports(version, pack, work, grype_database(args))}

    # The images and their reports take longest, so what is behind them fills the gaps.
    made = side_by_side({
        **({"data": lambda: steps.run("data", pack_data, work / "vulnerability-data", pack / "data")} if args.data else {}),
        "images": lambda: save_images(version, pack, work, args.split, steps),
        "reports": lambda: steps.run("reports", scan, pack / "reports", work / "scan", still_there=lambda made: same(made["images"])),
        "rebuild": pack_folder("rebuild", lambda folder: rebuild_inputs(version, folder, work, aflpp, args.extra_rpm)),
        "host-setup": pack_folder("host-setup", lambda folder: fetch_rpms("host", folder, work, HOST_RPMS)),
        "tools": pack_folder("tools", lambda folder: tools(version, folder, work))})
    scanned = made["reports"]["scanned"]
    shutil.copyfile(ROOT / GUIDE, pack / "START-HERE.md")
    shutil.copyfile(ROOT / RECEIVER, pack / "spt-pack.sh")
    (pack / "spt-pack.sh").chmod(0o755)
    shutil.copyfile(ROOT / VERSIONS, pack / "spt-version")
    contents(version, commit, pack, args.data, scanned)
    return checksums(pack)


def main():
    sys.path.insert(0, str(ROOT / "commands"))
    import command_help

    parser = command_help.Parser(
        prog=command_help.typed(), description=__doc__.split("\n\n")[0], allow_abbrev=False, guide="docs/tasks/testing-pack.md",
        then="Carry the folder over. There, bash spt-pack.sh init sets it up.", epilog="It needs Docker, internet and a checkout without changes.",
        calls=[("make testing-pack", "Pack this version of SPT, with all images"), (f"{command_help.typed()} --output ~/pack --data", "The same into a folder of your own, without vulnerability data")],
        parts={"The pack": ["--output", "--version", "--split"], "What goes in beside SPT": ["--data", "--data-dir", "--extra-rpm"]})
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/testing-pack", help="folder for the pack")
    parser.add_argument("--version", help="its name. A release is a number, such as 1.0.0-rc.1 (default: testing-DATE-COMMIT)")
    parser.add_argument("--split", type=bytes_of, default="1900M", metavar="SIZE", help="largest file (default: 1900M)")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data-bundles/sources", help="folder with the fetched data")
    parser.add_argument("--data", nargs="*", default=["grype-db", "osv"], metavar="NAME",
                        help="folders of --data-dir to pack as the vulnerability data. Without a name: none (default: grype-db osv)")
    parser.add_argument("--extra-rpm", nargs="+", default=[], metavar="NAME", help="more Rocky packages for project images (default: none)")
    args = parser.parse_args()
    args.data = [name.rstrip("/") for name in args.data]
    try:
        make(args)
    except Problem as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
