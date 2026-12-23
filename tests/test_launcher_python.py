"""The launcher refuses wheels for another CPython before it writes, and only then."""

import sys

import pytest

from test_component_setup import CLI, apply, entry, invoke, prepare, select


HERE = f"cp3{sys.version_info[1]}"
OTHER = f"cp3{sys.version_info[1] - 1}"


def delivery(tmp, name, specs, wheels):
    source = prepare(tmp / f"{name} source", specs)
    for component, files in wheels.items():
        folder = source / component / "profile/wheels"
        folder.mkdir(parents=True)
        for wheel in files:
            (folder / wheel).write_bytes(b"wheel")
    packed = tmp / name
    return [packed, "--sha256", invoke("pack", source, packed)["sha256"]]


def compiled(tag):
    return [f"rpds_py-1.0-{tag}-{tag}-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", "attrs-1.0-py3-none-any.whl"]


@pytest.mark.parametrize("selected", ["reporting", "documents"])
def test_wheels_for_another_python_stop_before_any_write(tmp_path, selected):
    media = delivery(tmp_path, "media", {"reporting": entry(), "documents": entry(reporting=1)},
                     {"reporting": compiled(OTHER)})
    root = tmp_path / "root"
    request = select("init", root, media, selected)
    for args in (request, [*request, "--apply", "0" * 64]):
        message = invoke(*args, error="PYTHON")["message"]
        assert message.startswith(f"reporting needs CPython 3.{OTHER[3:]}. ")
        assert f"python3.{OTHER[3:]}. Nothing changed." in message
        assert not root.exists()
    # Looking at a delivery needs no particular Python.
    assert invoke("tasks", *media, "--root", root)["available"].keys() == {"reporting", "documents"}


def test_wheels_that_run_here_and_deliveries_without_wheels_install(tmp_path):
    fits = [*compiled(HERE), f"cryptography-1.0-{OTHER}-abi3-manylinux_2_28_x86_64.whl",
            "capstone-1.0-py3-none-manylinux_2_17_x86_64.whl"]
    media = delivery(tmp_path, "media", {"reporting": entry(), "notes": entry(), "other": entry()},
                     {"reporting": fits, "other": compiled(OTHER)})
    active = apply(select("init", tmp_path / "root", media, "reporting", "notes"))["active"]
    assert active.keys() == {"reporting", "notes"}
    invoke(*select("update", tmp_path / "root", media, "other"), error="PYTHON")
    assert invoke("status", "--root", tmp_path / "root")["active"] == active


def test_wheels_for_two_pythons_install_on_either(tmp_path):
    both = [*compiled(HERE), *compiled(OTHER)[:1]]
    media = delivery(tmp_path, "media", {"both": entry(), "mixed": entry()}, {
        "both": both, "mixed": [*both, f"cffi-1.0-{OTHER}-{OTHER}-manylinux_2_28_x86_64.whl"]})
    assert apply(select("init", tmp_path / "root", media, "both"))["active"].keys() == {"both"}
    # Every package needs a wheel that fits, not only one of them.
    invoke(*select("update", tmp_path / "root", media, "mixed"), error="PYTHON")


def test_an_installation_for_another_python_can_still_be_read_changed_and_rolled_back(tmp_path):
    media = delivery(tmp_path, "first", {"reporting": entry()}, {"reporting": compiled(OTHER)})
    # Make the installation as that Python would have made it.
    line = 'here = f"cp{sys.version_info[0]}{sys.version_info[1]}"'
    source = CLI.read_text(encoding="utf-8")
    assert source.count(line) == 1
    earlier = tmp_path / "earlier spt"
    earlier.write_text(source.replace(line, f'here = "{OTHER}"'), encoding="utf-8")
    root = tmp_path / "root"
    request = select("init", root, media, "reporting")
    plan = invoke(*request, launcher=earlier)["plan_sha256"]
    before = invoke(*request, "--apply", plan, launcher=earlier)["active"]

    assert invoke("status", "--root", root)["active"] == before
    assert invoke("tasks", "--root", root)["active"].keys() == before.keys()
    extra = delivery(tmp_path, "second", {"notes": entry(reporting=1)}, {})
    assert apply(select("update", root, extra, "notes"))["active"].keys() == {"reporting", "notes"}
    assert apply(["rollback", "--root", root])["active"] == before
