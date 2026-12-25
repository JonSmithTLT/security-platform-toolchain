"""Lock synthetic groups with a fake resolver. No test uses the network."""

import io
import subprocess

from packaging.tags import compatible_tags, cpython_tags
from packaging.version import Version
import pytest

from scripts import lock_wheels as locks, wheel_profile


INPUTS = {"alpha": "# Example group\nzeta\nbeta<2\n", "omega": "beta\n"}
RELEASES = {
    "zeta": ("3.0", ["zeta-3.0-cp312-cp312-manylinux_2_28_x86_64.whl",
                     "zeta-3.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
                     "zeta-3.0-cp39-abi3-manylinux_2_28_x86_64.whl"]),
    "beta": ("1.5", ["beta-1.5-py3-none-any.whl"]),
}


def digest(name):
    return locks.hashlib.sha256(name.encode()).hexdigest()


@pytest.fixture
def folder(tmp_path):
    folder = tmp_path / "requirements" / "py312"
    folder.mkdir(parents=True)
    for group, text in INPUTS.items():
        (folder / f"{group}.in").write_bytes(text.encode())
    return folder


@pytest.fixture
def uv(monkeypatch, tmp_path):
    """Answer like uv: first the pins with their origin, then the wheels of those pins."""
    calls = []

    def run(command, *, cwd, env, check, timeout, stdin, capture_output, encoding):
        assert check and capture_output and timeout > 0 and stdin == subprocess.DEVNULL
        assert set(env) == {"HOME", "PATH", "UV_CACHE_DIR"}
        assert not list(cwd.glob("*.lock")), "uv would prefer the pins of an earlier lock"
        calls.append(command)
        source = (cwd / command[-1]).read_bytes().decode()
        assert "\r" not in source
        wanted = sorted(name for name in RELEASES if name in source)
        if "pylock.toml" not in command:
            if "missing" in source:
                raise subprocess.CalledProcessError(1, command, stderr="missing has no usable wheels\n")
            text = "".join(f"{name}=={RELEASES[name][0]}\n    # via -r {command[-1]}\n" for name in wanted)
        else:
            text = "".join(
                f'[[packages]]\nname = "{name}"\nversion = "{RELEASES[name][0]}"\nwheels = [' + ", ".join(
                    f'{{ url = "https://example.invalid/{file}", hashes = {{ sha256 = "{digest(file)}" }} }}'
                    for file in RELEASES[name][1]) + "]\n" for name in wanted)
        return subprocess.CompletedProcess(command, 0, stdout=text)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("UV_INDEX_URL", "unapproved")
    (tmp_path / "tool").mkdir()
    return tmp_path / "tool" / "uv", calls


def written(folder):
    return {path.name: path.read_bytes() for path in [*folder.iterdir(), locks.ledger_path(folder)] if path.exists()}


@pytest.mark.parametrize("minor", [11, 12])
def test_tags_match_the_order_of_pip_on_the_target(minor):
    version, interpreter = (3, minor), f"cp3{minor}"
    expected = [*cpython_tags(version, [interpreter], locks.PLATFORMS),
                *compatible_tags(version, interpreter, locks.PLATFORMS)]
    assert [str(tag) for tag in expected] == list(locks.target_tags(f"3.{minor}"))


def test_platforms_name_every_tag_from_glibc_2_28_down():
    assert set(locks.PLATFORMS) == {f"manylinux_2_{minor}_x86_64" for minor in range(5, 29)} | {
        "manylinux1_x86_64", "manylinux2010_x86_64", "manylinux2014_x86_64"}
    assert locks.PLATFORMS[0] == "manylinux_2_28_x86_64" and len(set(locks.PLATFORMS)) == len(locks.PLATFORMS)


@pytest.mark.parametrize(("best", "others"), [
    ("a-1-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl", ["a-1-cp312-cp312-manylinux2014_x86_64.whl"]),
    ("a-1-cp312-cp312-manylinux1_x86_64.whl", ["a-1-cp312-abi3-manylinux_2_28_x86_64.whl", "a-1-py3-none-any.whl"]),
    ("a-1-cp36-abi3-manylinux_2_12_x86_64.whl", ["a-1-py3-none-any.whl", "a-1-cp312-cp312-manylinux_2_34_x86_64.whl"]),
    ("a-1-py2.py3-none-any.whl", ["a-1-cp312-cp312-musllinux_1_2_x86_64.whl", "a-1-cp312-cp312-win_amd64.whl",
                                  "a-1-cp313-cp313-manylinux_2_28_x86_64.whl",
                                  "a-1-cp312-cp312-manylinux_2_28_aarch64.whl"]),
])
def test_one_wheel_is_chosen_as_pip_would(best, others):
    tags = locks.target_tags("3.12")
    assert locks.choose([*others, best], tags) == locks.choose([best, *others], tags) == best


def test_no_fitting_wheel_and_a_tie_are_errors():
    tags = locks.target_tags("3.12")
    with pytest.raises(locks.Problem, match="no wheel fits"):
        locks.choose(["a-1-cp312-cp312-manylinux_2_34_x86_64.whl"], tags)
    with pytest.raises(locks.Problem, match="equally well"):
        locks.choose(["a-1-1-py3-none-any.whl", "a-1-2-py3-none-any.whl"], tags)


def test_same_inputs_give_the_same_bytes_and_readable_files(folder, uv, monkeypatch):
    tool, calls = uv
    assert locks.lock_folder(tool, "3.12", folder) == (2, 3)
    first = written(folder)
    for name, data in first.items():
        assert b"\r" not in data and data.endswith(b"\n"), name
    best = RELEASES["zeta"][1][0]
    beta = RELEASES["beta"][1][0]
    assert first["py312-wheels.sha256"].decode().splitlines() == [
        f"{digest(beta)}  alpha/{beta}", f"{digest(best)}  alpha/{best}", f"{digest(beta)}  omega/{beta}"]
    for command in calls:
        text = " ".join(command)
        assert "--only-binary :all:" in text and f"--exclude-newer {locks.CUTOFF}" in text
        assert "--python-platform x86_64-manylinux_2_28" in text and "--python-version 3.12.16" in text
        assert "--no-config" in command and "--default-index https://pypi.org/simple" in text
        assert ("--no-deps" in command) == ("pylock.toml" in command)

    # A Windows checkout has CRLF inputs and old locks. The result must not change.
    for path in folder.iterdir():
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    locks.check("3.12", folder)
    locks.lock_folder(tool, "3.12", folder)
    assert {name: data for name, data in written(folder).items() if not name.endswith(".in")} == {
        name: data for name, data in first.items() if not name.endswith(".in")}

    # The wheel tools read these files with their own parsers.
    monkeypatch.setattr(wheel_profile, "LOCKS", folder)
    monkeypatch.setitem(wheel_profile.GROUPS, "reporting", "alpha")
    monkeypatch.setattr(wheel_profile, "REPORTING", {"beta"})
    pins, selected, _ = wheel_profile.selection("reporting")
    assert pins == {"beta": "1.5", "zeta": "3.0"} and selected == {"beta"}
    assert wheel_profile.approvals(locks.ledger_path(folder))[f"alpha/{best}"] == digest(best)


def test_failures_name_every_group_and_keep_the_old_files(folder, uv):
    tool, _ = uv
    locks.lock_folder(tool, "3.12", folder)
    (folder / "alpha.in").write_text("missing\n")
    (folder / "omega.in").write_text("missing\nzeta\n")
    before = written(folder)
    with pytest.raises(locks.Problem) as error:
        locks.lock_folder(tool, "3.12", folder)
    assert "alpha.in: uv failed\nmissing has no usable wheels" in str(error.value) and "omega.in" in str(error.value)
    assert written(folder) == before


def test_wheels_for_other_pins_are_refused(folder, uv, monkeypatch):
    answer = subprocess.run

    def other(command, **options):
        result = answer(command, **options)
        if "pylock.toml" in command:
            result.stdout = result.stdout.replace('version = "1.5"', 'version = "1.4"')
        return result

    monkeypatch.setattr(subprocess, "run", other)
    with pytest.raises(locks.Problem, match="alpha: uv listed wheels for other pins\nomega: uv listed"):
        locks.lock_folder(uv[0], "3.12", folder)
    assert not list(folder.glob("*.lock"))


def test_a_group_without_pins_is_refused(folder, uv):
    (folder / "omega.in").write_text("# nothing yet\n")
    with pytest.raises(locks.Problem, match="omega: no pins"):
        locks.lock_folder(uv[0], "3.12", folder)


@pytest.mark.parametrize(("system", "machine"), [("win32", "AMD64"), ("linux", "aarch64")])
def test_another_host_is_refused_before_the_download(folder, monkeypatch, system, machine, capsys):
    def download(*_, **__):
        raise AssertionError("the host check must come first")

    monkeypatch.setattr(locks.urllib.request, "urlopen", download)
    monkeypatch.setattr(locks.sys, "platform", system)
    monkeypatch.setattr(locks.platform, "machine", lambda: machine)
    assert locks.main(["--requirements", str(folder.parent), "--python", "3.12"]) == 1
    assert "use Linux x86-64 to resolve" in capsys.readouterr().err


def test_a_later_cutoff_for_a_security_fix_is_passed_on_and_recorded(folder, uv, monkeypatch):
    tool, calls = uv
    monkeypatch.setattr(locks, "LATER", {"zeta": ("2027-01-02T00:00:00Z", "GHSA-example")})
    locks.lock_folder(tool, "3.12", folder)
    assert all("--exclude-newer-package=zeta=2027-01-02T00:00:00Z" in command for command in calls)
    assert "# zeta: releases before 2027-01-02T00:00:00Z, for GHSA-example.\n" in (folder / "alpha.lock").read_text()
    monkeypatch.setattr(locks, "LATER", {})
    with pytest.raises(locks.Problem, match="out of date"):
        locks.check("3.12", folder)


def test_a_later_cutoff_for_a_package_that_no_group_pins_is_refused_before_writing(folder, uv, monkeypatch):
    """A misspelled name would change nothing, while the lock header says that it did."""
    locks.lock_folder(uv[0], "3.12", folder)
    before = written(folder)
    monkeypatch.setattr(locks, "LATER", {name: ("2027-01-02T00:00:00Z", "GHSA-example") for name in ("Zeta", "zetta")})
    with pytest.raises(locks.Problem, match="LATER names zetta, but no group in py312 pins it"):
        locks.lock_folder(uv[0], "3.12", folder)
    assert written(folder) == before


@pytest.mark.parametrize(("name", "old", "new", "message"), [
    ("alpha.in", "beta<2", "beta<3", "py312/alpha.lock is out of date"),
    ("alpha.lock", "CPython 3.12.16", "CPython 3.12.1", "alpha.lock is out of date"),
    ("alpha.lock", "zeta==3.0", "zeta==3.1", "differ for alpha/zeta"),
    ("alpha.lock", "zeta==3.0", "zeta>=3.0", "expected name==version"),
    ("alpha.lock", "zeta==3.0", "zeta==03.0", "alpha.lock: leading zero in the version of zeta==03.0"),
    ("alpha.lock", "zeta==3.0", "zeta==3.0\nzeta==3.0", "duplicate pin"),
    ("ledger", "alpha/beta-1.5", "alpha/beta-1.4", "differ for alpha/beta"),
    ("ledger", "alpha/beta-1.5-py3-none-any", "alpha/beta-1.5-cp311-cp311-manylinux_2_17_x86_64", "does not fit"),
    ("ledger", f"{digest('beta-1.5-py3-none-any.whl')}  omega/beta-1.5-py3-none-any.whl\n", "", "differ for omega/beta"),
    ("ledger", f"{digest('beta-1.5-py3-none-any.whl')}  omega/", "0  omega/", "expected SHA-256"),
    ("ledger", "  omega/beta-1.5-py3-none-any.whl\n",
     f"  omega/beta-1.5-py3-none-any.whl\n{'0' * 64}  omega/beta-1.5-py3-none-manylinux1_x86_64.whl\n",
     "two wheels for omega/beta"),
    ("ledger", "  omega/beta-1.5", "  aaa/beta-1.5", "not sorted"),
    ("ledger", digest(RELEASES["zeta"][1][0]), "0" * 64, "py312/alpha.lock does not match its rows"),
    ("ledger", *RELEASES["zeta"][1][:2], "alpha.lock does not match its rows"),
    ("alpha.lock", "Ledger rows SHA-256: ", "Ledger rows SHA-256: 0", "alpha.lock does not match its rows"),
])
def test_check_finds_each_difference(folder, uv, name, old, new, message):
    locks.lock_folder(uv[0], "3.12", folder)
    locks.check("3.12", folder)
    path = locks.ledger_path(folder) if name == "ledger" else folder / name
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))
    with pytest.raises(locks.Problem, match=message):
        locks.check("3.12", folder)


@pytest.mark.parametrize("name", ["alpha.lock", "py312-wheels.sha256"])
@pytest.mark.parametrize("mark", ["\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029", None])
def test_check_finds_other_line_breaks_and_a_missing_last_newline(folder, uv, name, mark):
    locks.lock_folder(uv[0], "3.12", folder)
    path = folder / name if name.startswith("alpha") else locks.ledger_path(folder)
    text = path.read_bytes().decode()
    last = text.rindex("\n", 0, -1)
    path.write_bytes((text[:-1] if mark is None else text[:last] + mark + text[last + 1:]).encode())
    with pytest.raises(locks.Problem, match=f"{name}: every line must end with LF"):
        locks.check("3.12", folder)


def test_check_accepts_other_comments_blank_lines_and_pin_order(folder, uv):
    """The limits that docs/dependencies.md states for an edit to one lock."""
    locks.lock_folder(uv[0], "3.12", folder)
    path = folder / "alpha.lock"
    text = path.read_bytes().decode()
    start = text.index("beta==")
    for changed in (text.replace("# via", "# from"), text + "\n", text[:start] + "zeta==3.0\nbeta==1.5\n"):
        assert changed != text
        path.write_bytes(changed.encode())
        locks.check("3.12", folder)


def test_check_accepts_an_edit_that_also_updates_the_header(folder, uv):
    """The limit that docs/dependencies.md states: only new locks from the script prove the pins and hashes."""
    locks.lock_folder(uv[0], "3.12", folder)
    lock, ledger, source = folder / "omega.lock", locks.ledger_path(folder), folder / "omega.in"
    row = f"{digest('beta-1.5-py3-none-any.whl')}  omega/beta-1.5-py3-none-any.whl\n"
    changed = f"{'0' * 64}  omega/beta-1.4-py3-none-any.whl\n"
    old, new = locks.header("3.12", "omega", source.read_bytes()), locks.header("3.12", "omega", b"beta<1.5\n")
    source.write_bytes(b"beta<1.5\n")
    ledger.write_text(ledger.read_text().replace(row, changed))
    lock.write_text(lock.read_text().replace(old, new).replace("beta==1.5", "beta==1.4"))
    with pytest.raises(locks.Problem, match="omega.lock does not match its rows"):
        locks.check("3.12", folder)
    lock.write_text(lock.read_text().replace(locks.rows_line([row]), locks.rows_line([changed])))
    locks.check("3.12", folder)


@pytest.mark.parametrize("name", ["alpha.in", "alpha.lock", "py312-wheels.sha256"])
def test_a_file_that_is_not_utf_8_is_named(folder, uv, name, capsys):
    locks.lock_folder(uv[0], "3.12", folder)
    path = folder / name if name.startswith("alpha") else locks.ledger_path(folder)
    path.write_bytes(path.read_bytes() + b"# \xff\n")
    assert locks.main(["--requirements", str(folder.parent), "--python", "3.12", "--check"]) == 1
    name = f"py312/{name}" if name.startswith("alpha") else name
    assert f"lock_wheels: {name} is not UTF-8" in capsys.readouterr().err


@pytest.mark.parametrize("line", [
    "--index-url https://example.invalid/simple", "--extra-index-url=https://example.invalid/simple",
    "-r other.in", "-e .", "--no-binary zeta", "--pre", "zeta --no-binary :all:", "zeta==3.0 --hash=sha256:00",
    "zeta @ https://example.invalid/zeta-3.0-py3-none-any.whl", "zeta@file:///zeta-3.0-py3-none-any.whl",
    "https://example.invalid/zeta-3.0-py3-none-any.whl", "git+https://example.invalid/zeta", "./zeta", "/zeta",
    "zeta \\", "zeta==${VERSION}", "\ufeffzeta", "# a comment\r--pre",
    "zeta-3.0-py3-none-any.whl", "zeta-3.0.tar.gz", "zeta-3.0.tgz", "zeta.tar", "zeta.tar.bz2", "zeta.zip", "zeta.ZIP",
    "zeta.zip[a]", "zeta.whl; python_version > '3'",
])
def test_an_input_holds_only_package_names_and_limits(folder, uv, line):
    tool, calls = uv
    locks.lock_folder(tool, "3.12", folder)
    (folder / "omega.in").write_bytes(f"beta\n{line}\n".encode())
    calls.clear()
    for run in (lambda: locks.lock_folder(tool, "3.12", folder), lambda: locks.check("3.12", folder)):
        with pytest.raises(locks.Problem, match="py312/omega.in: expected a package name"):
            run()
    assert not calls


def test_an_input_can_hold_limits_extras_markers_and_comments(folder):
    text = ("# -r in a comment, https://example.invalid @ here\n\n  ruamel.yaml  # why\nfabric>=3.2.3\n"
            "pdfminer.six\nzip\nzeta.zipper\nzeta-tar.gz-1\n"
            "Zeta_a[b, c-d] >= 1.0, != 1.2.*\nbeta==1!1.0+local.1\n"
            "tomli~=2.0; python_version >= '3.12' and (sys_platform == \"linux\")\n").encode()
    (folder / "omega.in").write_bytes(text)
    assert locks.sources(folder)["omega"] == text


@pytest.mark.parametrize("name", ["Bad", "bad_group", "bad group", "-bad", "bad.1"])
def test_a_bad_group_name_is_refused_before_resolving(folder, uv, name):
    tool, calls = uv
    (folder / f"{name}.in").write_text("beta\n")
    with pytest.raises(locks.Problem, match="use lowercase letters"):
        locks.lock_folder(tool, "3.12", folder)
    assert not calls


def test_a_wheel_name_can_spell_the_version_with_leading_zeros(folder, uv, monkeypatch):
    monkeypatch.setitem(RELEASES, "beta", ("2015.4.28", ["beta-2015.04.28-py2.py3-none-any.whl"]))
    locks.lock_folder(uv[0], "3.12", folder)
    locks.check("3.12", folder)
    assert "beta==2015.4.28\n" in (folder / "omega.lock").read_text()
    assert "omega/beta-2015.04.28-py2.py3-none-any.whl\n" in locks.ledger_path(folder).read_text()
    for version in ("0", "0.0", "1.10", "1.0.0", "10.20rc10", "2026.1.post100", "1!0.5"):
        assert locks.normal_version(version) == str(Version(version)) == version
    assert locks.normal_version("00.010rc01") == str(Version("00.010rc01")) == "0.10rc1"


def test_the_committed_locks_agree():
    """Offline. It does not prove that a hash or a pin is right: regenerate the locks for that."""
    locks.check("3.12", locks.REQUIREMENTS / "py312")


def test_check_command_needs_no_network_and_reports_missing_and_stray_files(folder, uv, monkeypatch, capsys):
    tool, _ = uv
    locks.lock_folder(tool, "3.12", folder)

    def offline(*_, **__):
        raise AssertionError("the check must not start a resolver or a download")

    monkeypatch.setattr(subprocess, "run", offline)
    monkeypatch.setattr(locks.urllib.request, "urlopen", offline)
    command = ["--requirements", str(folder.parent), "--python", "3.12", "--check"]
    assert locks.main(command) == 0
    assert capsys.readouterr().out == "py312: inputs, locks and ledger agree\n"
    (folder / "omega.in").unlink()
    assert locks.main(command) == 1
    assert "py312/omega.lock has no omega.in" in capsys.readouterr().err
    (folder / "omega.lock").unlink()
    (folder / "alpha.lock").unlink()
    assert locks.main(command) == 1
    assert "py312/alpha.lock is missing" in capsys.readouterr().err
    monkeypatch.setitem(locks.PYTHONS, "3.13", "3.13.0")
    assert locks.main(["--requirements", str(folder.parent), "--python", "3.13", "--check"]) == 1
    assert "no .in files" in capsys.readouterr().err


@pytest.mark.parametrize("options", [[], ["--check"]])
def test_the_python_version_must_be_named(folder, uv, monkeypatch, options, capsys):
    """Without this, one command would also replace the locks of the other folder."""
    tool, calls = uv
    locks.lock_folder(tool, "3.12", folder)
    calls.clear()
    monkeypatch.setattr(locks, "install_uv", lambda _: tool)
    monkeypatch.setattr(locks.sys, "platform", "linux")
    monkeypatch.setattr(locks.platform, "machine", lambda: "x86_64")
    with pytest.raises(SystemExit) as error:
        locks.main(["--requirements", str(folder.parent), *options])
    assert error.value.code == 2 and "--python" in capsys.readouterr().err and not calls


def test_a_changed_resolver_download_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(locks.urllib.request, "urlopen", lambda *_, **__: io.BytesIO(b"other bytes"))
    with pytest.raises(locks.Problem, match="pinned SHA-256"):
        locks.install_uv(tmp_path)
    assert not list(tmp_path.iterdir())
