"""Keep the Rocky 8 tools base on the same shared files and Python pins as the rest of the tree."""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = "images/tools-base/Dockerfile"


def instructions(path):
    source = (ROOT / path).read_text(encoding="utf-8").replace("\\\n", "")
    return [" ".join(line.split()) for line in source.splitlines() if line.strip() and not line.startswith("#")]


def test_tools_base_has_the_shared_files_and_the_non_root_user():
    lines = instructions(TOOLS)
    assert sum(line.startswith("COPY common/") for line in lines) == 5
    assert "COPY schemas/ /usr/local/share/spt/schemas/" in lines
    assert "groupadd --gid 1001 spt && useradd --uid 1001 --gid spt --shell /bin/bash --create-home spt" in " ".join(lines)
    assert lines[-4:] == ["WORKDIR /workspace", "USER spt",
                          'ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]', 'CMD ["/bin/bash"]']


@pytest.mark.parametrize("script", ["qualify-frontend.sh", "qualify-images.sh", "qualify-scanners.sh"])
def test_a_check_that_builds_the_base_from_a_copy_copies_all_it_needs(script):
    text = (ROOT / ".github/ci" / script).read_text(encoding="utf-8")
    listed, = [names for names in re.findall(r"^ *for file in (.*?); do$", text, re.M | re.S) if TOOLS.rpartition("/")[0] in names]
    staged = subprocess.run(["bash", "-c", f"printf '%s\\n' {listed}"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    needed = [name for line in instructions(TOOLS) if line.startswith("COPY ") and "--from=" not in line
              for name in line.split()[1:-1] if not name.startswith("--") and not name.endswith("/")]
    assert "common/logging.sh" in needed and set(needed) <= set(staged)


def test_tools_base_python_pins_match_the_core_wheels():
    text = (ROOT / "images/tools-base/requirements.txt").read_text(encoding="utf-8")
    pins = [line for line in text.splitlines() if not line.startswith("#")]
    lock = (ROOT / "requirements/py312/core-python.lock").read_text(encoding="utf-8").splitlines()
    wheels = dict(reversed(line.split()) for line in
                  (ROOT / "requirements/py312-wheels.sha256").read_text(encoding="utf-8").splitlines())
    names = set()
    for pin in pins:
        name, version, digest = re.fullmatch(r"([a-z-]+)==(\S+) --hash=sha256:([0-9a-f]{64})", pin).groups()
        assert f"{name}=={version}" in lock, pin
        wheel, = [path for path in wheels if path.startswith(f"core-python/{name.replace('-', '_')}-{version}-")]
        assert wheels[wheel] == digest, pin
        names.add(name)
    assert {"jsonschema", "rpds-py"} <= names
    install, = [line for line in instructions(TOOLS) if "pip install" in line]
    assert "python3.12 -m pip install" in install and "--require-hashes" in install and "--no-deps" in install


def test_the_protocol_image_installs_only_pinned_python_packages():
    text = (ROOT / "images/qa-protocol/requirements.txt").read_text(encoding="utf-8")
    pins = [re.fullmatch(r"([a-z0-9-]+)==(\S+) --hash=sha256:[0-9a-f]{64}", line) for line in text.splitlines() if not line.startswith("#")]
    assert all(pins)
    # attrs and pyserial are two of the packages that boofuzz brings in.
    assert {"boofuzz", "scapy", "attrs", "pyserial"} <= {pin[1] for pin in pins}
    recipe, = [line for line in instructions("images/qa-protocol/Dockerfile") if "pip install" in line]
    command, = [part for part in recipe.split("&&") if "pip install" in part]
    # Only the file names packages. Without --no-deps, or without pip check, a missing one would not stop the build.
    assert command.split()[1:] == ["install", "--no-cache-dir", "--disable-pip-version-check", "--require-hashes",
                                   "--only-binary=:all:", "--no-deps", "-r", "/run/requirements.txt"]
    assert "/opt/spt/venv/bin/pip check" in recipe


def test_the_scanners_image_builds_and_qualifies_on_the_tools_base():
    """Every way to build it starts from the same Rocky 8 base."""
    assert "ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest" in instructions(
        "images/scanners/Dockerfile")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert re.search(r"^scanners: tools-base ## .*\n\t\$\(DOCKER_BUILD\) --build-arg BASE_IMAGE=\$\(TOOLS_BASE_IMAGE\) ",
                     makefile, re.M)
    script = (ROOT / ".github/ci/qualify-scanners.sh").read_text(encoding="utf-8")
    assert '-f "$stage/images/tools-base/Dockerfile" -t "$base"' in script and "images/ghidra-reader/" not in script
    workflow = (ROOT / ".github/workflows/scanners-qualification.yml").read_text(encoding="utf-8")
    assert "      - images/tools-base/**\n" in workflow


# Asks the C library's way, but the module directly: what it says about an ID, and with how much room.
ASK = """
import ctypes, os, sys
module = ctypes.CDLL(sys.argv[1])
class Passwd(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("password", ctypes.c_char_p), ("uid", ctypes.c_uint), ("gid", ctypes.c_uint),
                ("gecos", ctypes.c_char_p), ("home", ctypes.c_char_p), ("shell", ctypes.c_char_p)]
class Group(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("password", ctypes.c_char_p), ("gid", ctypes.c_uint), ("members", ctypes.POINTER(ctypes.c_char_p))]
if os.getuid() == 0:
    os.setgroups([4444, 4445]); os.setgid(4343); os.setuid(4242)
def ask(function, key, entry, size=200):
    room, error = ctypes.create_string_buffer(size + 8), ctypes.c_int(0)
    room[size:] = b"unmoved!"
    state = getattr(module, "_nss_spt_" + function)(key, ctypes.byref(entry), room, ctypes.c_size_t(size), ctypes.byref(error))
    assert room[size:] == b"unmoved!"
    return state, error.value, entry, room
uid, gid = os.getuid(), os.getgid()
state, _, user, _room = ask("getpwuid_r", ctypes.c_uint(uid), Passwd())
assert (state, user.name, user.uid, user.gid, user.home) == (1, b"uid%d" % uid, uid, gid, b"/some/home"), (state, user.name)
assert ask("getpwnam_r", b"uid%d" % uid, Passwd())[2].uid == uid
for number in {gid, *os.getgroups()}:
    state, _, group, _room = ask("getgrgid_r", ctypes.c_uint(number), Group())
    assert (state, group.name, group.gid, group.members[0]) == (1, b"gid%d" % number, number, None)
    assert ask("getgrnam_r", b"gid%d" % number, Group())[2].gid == number
for name in (b"uid%d" % (uid + 1), b"uid0", b"uid", b"uid0%d" % uid, b"uid%dx" % uid, b"uid-1", b"uid4294967295", b"uid" + b"9" * 40, b"root", b""):
    assert ask("getpwnam_r", name, Passwd())[0] == 0, name
for function, entry in (("getpwuid_r", Passwd), ("getgrgid_r", Group)):
    assert ask(function, ctypes.c_uint(0), entry())[0] == 0
    assert ask(function, ctypes.c_uint(3999999999), entry())[0] == 0
    for size in range(200):
        state, error, _, _room = ask(function, ctypes.c_uint(uid if entry is Passwd else gid), entry(), size)
        assert state == 1 or (state, error) == (-2, 34), (size, state, error)
"""


@pytest.mark.skipif(not (sys.platform == "linux" and shutil.which("gcc")), reason="needs gcc on Linux")
def test_the_user_of_the_container_has_a_name():
    folder = Path(tempfile.mkdtemp(prefix="own-name-", dir="/tmp"))
    folder.chmod(0o755)  # tests that run as root ask as another user
    try:
        module = folder / "libnss_spt.so.2"
        subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-fvisibility=hidden", "-o", module,
                        ROOT / "images/tools-base/own-name.c"], check=True)
        module.chmod(0o755)
        run = subprocess.run([sys.executable, "-c", ASK, module], env={"HOME": "/some/home", "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
        assert run.returncode == 0, run.stderr
    finally:
        shutil.rmtree(folder)
