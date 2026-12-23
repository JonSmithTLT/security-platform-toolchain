"""Fetch and smoke synthetic wheel groups with stand-ins for pip, Python and Docker. No test uses the network."""

import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

from packaging.tags import compatible_tags, cpython_tags
from packaging.utils import parse_wheel_filename
import pytest

from scripts import fetch_wheelhouse as sender, lock_wheels as locks


ROOT = Path(__file__).resolve().parents[1]
FETCH = "data-bundles/fetch/fetch-python-wheels.sh"
SMOKE = "examples/python-wheelhouse-smoke/run-python-wheelhouse-smoke.sh"
WHEELS = {
    "core-python": {"zeta": ("2015.4.28", "zeta-2015.04.28-py3-none-any.whl"),
                    "two-parts": ("3.0", "two_parts-3.0-cp312-cp312-manylinux_2_28_x86_64.whl")},
    "rag-light": {"beta": ("1.5", "beta-1.5-py3-none-any.whl")},
}
linux = pytest.mark.skipif(sys.platform != "linux" or not shutil.which("make"),
                           reason="uses the Linux bash, coreutils and make interface")


def sha(name):
    return hashlib.sha256(name.encode()).hexdigest()


def write_locks(folder):
    """Commit-ready inputs, locks and ledger, as lock_wheels.py writes them."""
    folder.mkdir(parents=True)
    ledger = []
    for group, wheels in WHEELS.items():
        source = "".join(f"{name}\n" for name in wheels).encode()
        rows = sorted((f"{sha(file)}  {group}/{file}\n" for _, file in wheels.values()), key=lambda row: row[66:])
        pins = "".join(f"{name}=={version}\n" for name, (version, _) in sorted(wheels.items()))
        (folder / f"{group}.in").write_bytes(source)
        (folder / f"{group}.lock").write_bytes(
            (locks.header("3.12", group, source) + locks.rows_line(rows) + pins).encode())
        ledger += rows
    locks.ledger_path(folder).write_bytes("".join(ledger).encode())
    return folder


@pytest.fixture
def folder(tmp_path):
    return write_locks(tmp_path / "requirements" / "py312")


@pytest.fixture
def pip(monkeypatch):
    """Answer like pip download: one file for each pin. A wheel's bytes are its own name."""
    calls, faults = [], {}
    names = {name: file for wheels in WHEELS.values() for name, (_, file) in wheels.items()}

    def run(command, *, env, timeout, stdin, stdout, stderr, encoding, errors):
        assert stdin == subprocess.DEVNULL and timeout > 0 and env["PIP_CONFIG_FILE"] == os.devnull
        target, pins = Path(command[-3]), Path(command[-1]).read_text().splitlines()
        calls.append((command, pins))
        fault = faults.get(target.name)
        if fault == "timeout":
            raise subprocess.TimeoutExpired(command, timeout)
        if fault == "error":
            return subprocess.CompletedProcess(command, 1, stdout="ERROR: no matching distribution\n")
        for pin in pins:
            file = names[pin.split("==")[0]]
            (target / file).write_text(file)
        if fault == "changed":
            (target / file).write_text("other bytes")
        elif fault == "missing":
            (target / file).unlink()
        elif fault == "extra":
            (target / "extra-1.0-py3-none-any.whl").touch()
        return subprocess.CompletedProcess(command, 0, stdout="")

    monkeypatch.setattr(subprocess, "run", run)
    return calls, faults


def test_only_the_ledger_decides_what_pip_may_take(tmp_path, folder, pip, monkeypatch):
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://unapproved.invalid")
    assert sender.fetch(tmp_path / "out", locks=folder) == (2, 3)
    platforms = [part for name in locks.PLATFORMS for part in ("--platform", name)]
    for command, pins in pip[0]:
        assert command[:-4] == [
            sys.executable, "-I", "-B", "-m", "pip", "--isolated", "--no-input", "--disable-pip-version-check",
            "--cache-dir", command[9], "download", "--index-url", "https://pypi.org/simple",
            "--python-version", "3.12.16", "--implementation", "cp", "--abi", "cp312", *platforms,
            "--no-deps", "--require-hashes", "--only-binary=:all:",
        ]
        assert command[-4] == "--dest" and command[-2] == "-r"
        assert all(re.fullmatch(r"\S+==\S+ --hash=sha256:[0-9a-f]{64}", pin) for pin in pins)
    # The version comes from the lock. A wheel name can write the same version in another way.
    zeta = WHEELS["core-python"]["zeta"][1]
    assert f"zeta==2015.4.28 --hash=sha256:{sha(zeta)}" in pip[0][0][1]


def test_published_folder_repeats_the_ledger(tmp_path, folder, pip):
    out = tmp_path / "out"
    sender.fetch(out, locks=folder)
    ledger = locks.ledger_path(folder).read_bytes()
    assert (out / "SHA256SUMS").read_bytes() == ledger
    files = {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}
    assert files == {row[66:] for row in ledger.decode().splitlines()} | {"SHA256SUMS", "wheelhouse-manifest.json"}
    data = json.loads((out / "wheelhouse-manifest.json").read_text())
    assert {key: data[key] for key in ("schema_version", "python", "platform")} == {
        "schema_version": "1.0.0", "python": "3.12", "platform": "linux_x86_64"}
    entry = next(row for row in data["wheels"] if row["package"] == "two_parts")
    file = WHEELS["core-python"]["two-parts"][1]
    assert entry == {"package": "two_parts", "version": "3.0", "filename": file, "group": "core-python",
                     "sha256": sha(file), "python_target": "cp312", "platform_target": "linux_x86_64",
                     "source_lock": "core-python.lock"}
    assert {path.name for path in tmp_path.iterdir()} == {"requirements", "out"}
    # No date, or two archives of the same wheels would differ.
    assert not re.search(r"\d{4}-\d\d-\d\d", json.dumps(data))


def test_one_group_only(tmp_path, folder, pip):
    out = tmp_path / "out"
    assert sender.fetch(out, ["rag-light"], locks=folder) == (1, 1)
    assert {path.name for path in out.iterdir()} == {"rag-light", "SHA256SUMS", "wheelhouse-manifest.json"}
    assert (out / "SHA256SUMS").read_text().count("\n") == 1 and len(pip[0]) == 1


@pytest.mark.parametrize("fault", ["error", "timeout", "changed", "missing", "extra"])
def test_any_failed_group_fails_the_run_and_publishes_nothing(tmp_path, folder, pip, fault):
    calls, faults = pip
    faults["core-python"] = fault
    with pytest.raises(sender.Problem, match="^core-python: "):
        sender.fetch(tmp_path / "out", locks=folder)
    assert len(calls) == 2, "the other groups must still run, so that one run names every failure"
    faults["rag-light"] = "error"
    with pytest.raises(sender.Problem, match="(?s)^core-python: .*\nrag-light: "):
        sender.fetch(tmp_path / "out", locks=folder)
    assert {path.name for path in tmp_path.iterdir()} == {"requirements"}


def test_disagreeing_locks_unknown_groups_and_old_folders_stop_before_pip(tmp_path, folder, pip, monkeypatch, capsys):
    monkeypatch.setattr(sender, "LOCKS", folder)
    out = tmp_path / "out"
    assert sender.main([str(out), "--group", "other"]) == 1
    assert "no such group in py312: other" in capsys.readouterr().err
    out.mkdir()
    assert sender.main([str(out)]) == 1 and "exists" in capsys.readouterr().err
    out.rmdir()
    ledger = locks.ledger_path(folder)
    ledger.write_bytes(ledger.read_bytes().replace(sha(WHEELS["rag-light"]["beta"][1]).encode(), b"0" * 64))
    assert sender.main([str(out)]) == 1 and "does not match its rows" in capsys.readouterr().err
    assert not pip[0] and not out.exists()


def test_licence_inventory_lists_the_manifest_that_the_fetch_writes(tmp_path, folder, pip):
    wheels = tmp_path / "python-wheels" / "py312"
    wheels.parent.mkdir()
    sender.fetch(wheels, locks=folder)
    inventory = runpy.run_path(str(ROOT / "scripts/license-inventory.py"))
    entry, = (row for row in inventory["wheel_entries"](tmp_path) if row["name"] == "python-wheels-py312")
    assert Path(entry["source"]) == wheels / "wheelhouse-manifest.json"


def test_target_accepts_every_committed_wheel():
    """pip builds its tags from the options of the download. Each approved wheel must fit them."""
    tags = {*cpython_tags((3, 12), [sender.ABI], locks.PLATFORMS),
            *compatible_tags((3, 12), sender.ABI, locks.PLATFORMS)}
    groups, pins = sender.approved(sender.LOCKS)
    assert len(groups) == 25 and all(groups[group].keys() == pins[group].keys() for group in groups)
    assert all(parse_wheel_filename(file)[3] & tags for wheels in groups.values() for file, _ in wheels.values())


FAKE_PYTHON = r"""#!/bin/sh
# Stands in for "python3.12 -I -B .../scripts/fetch_wheelhouse.py FOLDER".
printf '%s\n' "$*" >> "$FAKE_LOG"
ledger=${3%/scripts/*}/requirements/py312-wheels.sha256 out=$4
[ "${FAKE_RESULT:-ok}" != fail ] || { echo "core-python: pip download failed" >&2; exit 1; }
mkdir "$out"
cp "$ledger" "$out/SHA256SUMS"
echo '{}' > "$out/wheelhouse-manifest.json"
cut -c67- "$ledger" | while read -r path; do
    mkdir -p "$out/${path%/*}"
    printf %s "${path#*/}" > "$out/$path"
done
[ "${FAKE_RESULT:-ok}" != changed ] || echo more >> "$out/rag-light/beta-1.5-py3-none-any.whl"
[ "${FAKE_RESULT:-ok}" != extra ] || touch "$out/rag-light/extra-1.0-py3-none-any.whl"
"""


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    for path in ("Makefile", FETCH, "scripts/artifact-cache.sh"):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / path, repo / path)
    write_locks(repo / "requirements" / "py312")
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "python3.12").write_text(FAKE_PYTHON)
    # Without rsync the cache uses cp. That copy must not flatten the group folders.
    (tools / "rsync").write_text("#!/bin/sh\nexit 1\n")
    for tool in tools.iterdir():
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "python.log"))
    monkeypatch.setenv("SPT_ARTIFACT_CACHE", str(tmp_path / "cache"))
    monkeypatch.delenv("FORCE_FETCH", raising=False)
    monkeypatch.delenv("WHEELHOUSE_LOG_DIR", raising=False)
    return repo


def fetch(repo, data, **env):
    return subprocess.run(["bash", FETCH, str(data)], cwd=repo, env={**os.environ, **env},
                          capture_output=True, text=True, timeout=60)


def downloads(repo):
    log = repo.parent / "python.log"
    return log.read_text().splitlines() if log.exists() else []


def tree(folder):
    return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


@linux
def test_shell_fetch_writes_only_the_wheels_and_a_log(checkout):
    before = tree(checkout)
    data = checkout.parent / "data"
    result = fetch(checkout, data)
    assert result.returncode == 0, result.stderr
    call, = downloads(checkout)
    assert call.startswith(f"-I -B {checkout}/scripts/fetch_wheelhouse.py {data}/python-wheels/.fetch.")
    after = tree(checkout)
    assert after.pop("artifacts/python-wheelhouse-fetch/py312-fetch.log") == b"" and after == before
    wheels = data / "python-wheels"
    assert [path.name for path in wheels.iterdir()] == ["py312"]
    assert (wheels / "py312/SHA256SUMS").read_bytes() == (
        checkout / "requirements/py312-wheels.sha256").read_bytes()


@linux
def test_shell_fetch_restores_only_a_cached_copy_that_the_ledger_approves(checkout):
    first, second = checkout.parent / "first", checkout.parent / "second"
    assert fetch(checkout, first).returncode == 0
    stale = second / "python-wheels/py312/core-python/old-1.0-py3-none-any.whl"
    stale.parent.mkdir(parents=True)
    stale.touch()
    result = fetch(checkout, second)
    assert result.returncode == 0 and "cache hit" in result.stdout and len(downloads(checkout)) == 1
    assert tree(second) == tree(first), "an old wheel must not stay next to the new ones"

    # A damaged entry with matching cache checksums is not enough. The ledger decides.
    entry, = (checkout.parent / "cache").iterdir()
    wheel = entry / "rag-light/beta-1.5-py3-none-any.whl"
    wheel.write_text("other bytes")
    sums = entry / ".spt-checksums"
    sums.write_text(re.sub(r"\w{64}(  \./rag-light/)", hashlib.sha256(b"other bytes").hexdigest() + r"\1",
                           sums.read_text()))
    result = fetch(checkout, second)
    assert result.returncode == 0 and "do not match" in result.stderr and len(downloads(checkout)) == 2
    assert tree(second).keys() == tree(first).keys()

    # A changed lock or ledger needs new wheels. FORCE_FETCH skips a good entry.
    assert fetch(checkout, second, FORCE_FETCH="1").returncode == 0 and len(downloads(checkout)) == 3
    lock = checkout / "requirements/py312/rag-light.lock"
    lock.write_bytes(lock.read_bytes() + b"# later\n")
    result = fetch(checkout, second)
    assert "cache hit" not in result.stdout and len(downloads(checkout)) == 4


@linux
@pytest.mark.parametrize("fault", ["fail", "changed", "extra"])
def test_failed_shell_fetch_keeps_the_last_good_wheels_and_caches_nothing(checkout, fault):
    data = checkout.parent / "data"
    old = data / "python-wheels/py312/old"
    old.mkdir(parents=True)
    result = fetch(checkout, data, FAKE_RESULT=fault)
    assert result.returncode == 1 and "ERROR" in result.stderr
    assert [path.name for path in (data / "python-wheels").iterdir()] == ["py312"] and old.is_dir()
    assert not (checkout.parent / "cache").exists()


def add(name):
    return lambda wheels, group: (wheels / group / name).write_text("not approved")


def alter(wheels, group):
    file, = (wheels / group).iterdir()
    file.write_text("other bytes")


def replace_with_link(wheels, group):
    file, = (wheels / group).iterdir()
    file.unlink()
    file.symlink_to("/absent")


def change_sums(wheels, group):
    sums = wheels / "SHA256SUMS"
    sums.write_text(sums.read_text() + "changed\n")


# Each case damages one group with one wheel, and names what the check must print.
DAMAGE = {
    "missing-group": (lambda wheels, group: shutil.rmtree(wheels / group), r"^missing: {group}/\S+\.whl$"),
    "altered-wheel": (alter, r"^{group}/\S+\.whl: FAILED$"),
    # pip prefers each of these to the approved wheel of the same version.
    "higher-build-tag": (add("beta-1.5-1-py3-none-any.whl"), r"^not approved: {group}/beta-1\.5-1-py3-none-any\.whl$"),
    "source-archive": (add("beta-1.5+x.tar.gz"), r"^not approved: {group}/beta-1\.5\+x\.tar\.gz$"),
    "broken-link": (replace_with_link, r"^not approved: {group}/\S+\.whl \(not a regular file\)$"),
    # It would change the archive's bytes.
    "empty-folder": (lambda wheels, group: (wheels / "old").mkdir(), r"^not approved: old \(empty folder\)$"),
    # The wheels are right, but the archive would carry a checksum file that nobody approved.
    "other-checksums": (change_sums, r"^missing or different: .*/SHA256SUMS$"),
}
damaged = pytest.mark.parametrize("case", DAMAGE)


def damage(case, wheels, group):
    change, message = DAMAGE[case]
    change(wheels, group)
    return re.compile(message.replace("{group}", group), re.M)


def make(repo, target):
    return subprocess.run(["make", "-s", target, f"DATA_DIR={repo.parent / 'data'}"], cwd=repo,
                          capture_output=True, text=True, timeout=60)


@linux
@damaged
def test_verify_target_names_every_wrong_file(checkout, case):
    wheels = checkout.parent / "data/python-wheels/py312"
    result = make(checkout, "python-wheelhouse-verify")
    assert result.returncode != 0 and not wheels.exists(), "without wheels there is nothing to approve"
    assert fetch(checkout, checkout.parent / "data").returncode == 0
    before = tree(wheels)
    result = make(checkout, "python-wheelhouse-verify")
    assert result.returncode == 0 and "exactly the 3 approved wheels" in result.stdout, result.stderr
    assert tree(wheels) == before and len(downloads(checkout)) == 1

    message = damage(case, wheels, "rag-light")
    result = make(checkout, "python-wheelhouse-verify")
    assert result.returncode != 0 and "approved wheels" not in result.stdout
    assert message.search(result.stderr), result.stderr


@linux
def test_check_names_all_wrong_files_in_one_run(checkout):
    assert fetch(checkout, checkout.parent / "data").returncode == 0
    wheels = checkout.parent / "data/python-wheels/py312"
    (wheels / "core-python" / WHEELS["core-python"]["zeta"][1]).unlink()
    messages = [damage(case, wheels, "rag-light") for case in ("altered-wheel", "higher-build-tag")]
    result = make(checkout, "python-wheelhouse-verify")
    assert "missing: core-python/zeta-" in result.stderr
    assert all(message.search(result.stderr) for message in messages), result.stderr


@linux
@damaged
def test_archive_holds_only_approved_wheels_and_is_the_same_each_time(checkout, case):
    wheels = checkout.parent / "data/python-wheels/py312"
    archive = checkout / "data-bundles/spt-python-wheels-py312.tar"

    def pack(date="0"):
        return subprocess.run(["make", "-s", "python-wheelhouse-archive", f"DATA_DIR={checkout.parent / 'data'}",
                               "DATA_BUNDLE_DIR=data-bundles", f"SOURCE_DATE_EPOCH={date}"], cwd=checkout,
                              capture_output=True, text=True, timeout=60)

    assert pack().returncode != 0 and not archive.exists(), "without wheels there is nothing to pack"
    assert fetch(checkout, checkout.parent / "data").returncode == 0
    result = pack()
    first = archive.read_bytes()
    assert result.returncode == 0, result.stderr
    assert (archive.parent / (archive.name + ".sha256")).read_text() == (
        f"{hashlib.sha256(first).hexdigest()}  {archive.name}\n")
    (wheels / "SHA256SUMS").touch()
    # The date of another commit changes nothing.
    assert pack("86400").returncode == 0 and archive.read_bytes() == first
    # The receiving side unpacks it and runs the same check.
    there = checkout.parent / "there/python-wheels"
    there.mkdir(parents=True)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(there)], check=True)
    packed = tree(wheels)
    del packed["wheelhouse-manifest.json"]
    assert tree(there / "py312") == packed
    check = subprocess.run(["bash", str(checkout / FETCH), "--check", str(there / "py312")], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr

    # tar would pack a link without the wheels behind it.
    wheels.rename(checkout.parent / "shared")
    wheels.symlink_to(checkout.parent / "shared")
    result = pack()
    assert result.returncode != 0 and "is a link" in result.stderr and archive.read_bytes() == first
    wheels.unlink()
    (checkout.parent / "shared").rename(wheels)

    message = damage(case, wheels, "rag-light")
    result = pack()
    assert result.returncode != 0 and message.search(result.stderr), result.stderr
    assert archive.read_bytes() == first


def probes():
    text = (ROOT / SMOKE).read_text(encoding="utf-8")
    return dict(re.findall(r"^    ([a-z-]+)\)\n        cat <<'PY'\n(.*?)\nPY$", text, re.M | re.S))


def test_smoke_has_one_probe_for_every_group():
    groups, _ = sender.approved(sender.LOCKS)
    found = probes()
    assert found.keys() == groups.keys()
    for group, code in found.items():
        compile(code, group, "exec")
        assert "except" not in code, f"{group}: only needs_library may accept a failed import"


@linux
def test_smoke_accepts_only_a_named_missing_library(tmp_path):
    text = (ROOT / SMOKE).read_text(encoding="utf-8")
    prelude = re.search(r"cat <<'PY'\n(import importlib\n.*?)\nPY\n", text, re.S)[1]
    (tmp_path / "broken.py").write_text("raise ImportError('failed to find libexample')")
    (tmp_path / "silent.py").write_text("raise RuntimeError('libexample')")

    def run(code):
        return subprocess.run([sys.executable, "-c", f"{prelude}\n{code}"], cwd=tmp_path, capture_output=True,
                              text=True, timeout=30)

    skipped = run("assert needs_library('broken', 'libexample') is None")
    assert skipped.returncode == 0 and "no system library libexample" in skipped.stdout
    assert run("needs_library('broken', 'libother')").returncode != 0
    assert run("assert needs_library('broken', 'libother', 'libexample') is None").returncode == 0
    assert run("needs_library('silent', 'libexample')").returncode != 0
    assert run("needs_library('absent_package', 'libexample')").returncode != 0
    assert run("assert needs_library('json', 'libexample').dumps(1) == '1'").returncode == 0


FAKE_SMOKE_DOCKER = r"""#!/bin/sh
# "run" stands in for one group.
case "$1" in
run)
    for arg in "$@"; do case "$arg" in *:/wheels:ro) wheels=${arg%:/wheels:ro} ;; esac; done
    echo "ran ${wheels##*/}"
    case " ${FAKE_FAIL:-} " in *" ${wheels##*/} "*) exit 1 ;; esac ;;
esac
"""


@pytest.fixture
def wheels(tmp_path, monkeypatch):
    """The real 25 groups with one synthetic wheel in each. A wheel's bytes are its own name."""
    repo, wheels, tools = tmp_path / "repo", tmp_path / "data/python-wheels/py312", tmp_path / "tools"
    for path in (SMOKE, FETCH):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / path, repo / path)
    locks = repo / "requirements/py312"
    shutil.copytree(ROOT / "requirements/py312", locks)
    rows = []
    for group in sorted(path.stem for path in locks.glob("*.lock")):
        file = f"{group.replace('-', '_')}-1.0-py3-none-any.whl"
        (wheels / group).mkdir(parents=True)
        (wheels / group / file).write_text(file)
        rows.append(f"{sha(file)}  {group}/{file}\n")
    (wheels / "wheelhouse-manifest.json").write_text("{}\n")
    for sums in (wheels / "SHA256SUMS", repo / "requirements/py312-wheels.sha256"):
        sums.write_text("".join(rows))
    tools.mkdir()
    (tools / "docker").write_text(FAKE_SMOKE_DOCKER)
    (tools / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    return wheels


def smoke(wheels):
    data = wheels.parents[1]
    result = subprocess.run(["bash", str(data.parent / "repo" / SMOKE), "registry", "tag", str(data)], capture_output=True,
                            text=True, timeout=60)
    return result, re.findall(r"^ran (\S+)$", result.stdout, re.M)


@linux
@damaged
def test_smoke_installs_nothing_from_a_folder_with_other_files(wheels, case):
    message = damage(case, wheels, "rag-light")
    result, ran = smoke(wheels)
    assert result.returncode == 1 and not ran and "does not hold exactly the wheels" in result.stderr
    assert message.search(result.stderr), result.stderr


@linux
def test_smoke_fails_for_a_group_without_a_probe(wheels):
    requirements = wheels.parents[2] / "repo/requirements"
    (wheels / "rag-light").rename(wheels / "new-group")
    (requirements / "py312/rag-light.lock").rename(requirements / "py312/new-group.lock")
    for sums in (wheels / "SHA256SUMS", requirements / "py312-wheels.sha256"):
        sums.write_text(sums.read_text().replace("  rag-light/", "  new-group/"))
    result, ran = smoke(wheels)
    assert result.returncode == 1 and len(ran) == 24 and "no import probe for new-group" in result.stderr


@linux
@pytest.mark.parametrize("case", ["pass", "two-groups", "lock"])
def test_smoke_fails_when_any_group_fails(wheels, monkeypatch, case):
    locks = wheels.parents[2] / "repo/requirements/py312"
    groups = sorted(path.stem for path in locks.glob("*.lock"))
    failed = {"two-groups": ["ci-integration", "testing-extended"], "lock": ["rag-light"]}.get(case, [])
    if case == "two-groups":
        monkeypatch.setenv("FAKE_FAIL", " ".join(failed))
    elif case == "lock":
        (locks / "rag-light.lock").unlink()
    result, ran = smoke(wheels)
    assert ran == [group for group in groups if case != "lock" or group not in failed]
    assert re.findall(r"^\[PASS\] ([a-z-]+)$", result.stdout, re.M) == [g for g in groups if g not in failed]
    if case == "pass":
        assert result.returncode == 0 and "smoke passed: 25 groups" in result.stdout
    else:
        assert result.returncode == 1 and f"{len(failed)} of 25 groups: {' '.join(failed)}" in result.stderr
        assert re.findall(r"^\[FAIL\] (\S+)$", result.stderr, re.M) == failed
