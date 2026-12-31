"""The package guides have a line for every package of their image, and the check notices when they do not."""

import importlib.util
import json
import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("package_guides", ROOT / "scripts/package_guides.py")
guides = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guides)


@pytest.fixture
def copy(tmp_path):
    for name in (guides.NPM, guides.PYTHON, "docs/tasks"):
        shutil.copytree(ROOT / name, tmp_path / name)
    return tmp_path


def test_the_guides_of_this_repository_are_complete():
    assert list(guides.check(ROOT)) == []


@pytest.mark.parametrize("page, name", [(page, name) for page, names in guides.packages(ROOT) for name in (min(names), max(names))])
def test_a_missing_double_or_unknown_package_and_an_old_version_are_reported(copy, page, name):
    text = (copy / page).read_text(encoding="utf-8")
    row = re.search(rf"^\| `{name}` \| (\S+) \|.*\n", text, re.MULTILINE)
    for changed, message in (("", f"{name} is in the image and needs one line"),
                             (row[0] * 2, f"{name} is in the image and needs one line"),
                             (row[0] + "| `left-pad` | 1.3.0 | Spaces | |\n", "the image does not offer left-pad"),
                             (row[0].replace(row[1], "0.0.1"), f"{name} is {row[1]} now, not 0.0.1")):
        (copy / page).write_text(text.replace(row[0], changed), encoding="utf-8")
        found, = guides.check(copy)
        assert message in found
    guides.write(copy)
    assert (copy / page).read_text(encoding="utf-8") == text


def change(file, edit):
    value = json.loads(file.read_text(encoding="utf-8"))
    edit(value)
    file.write_text(json.dumps(value), encoding="utf-8")


def test_a_package_that_is_new_in_the_image_needs_a_line(copy):
    change(copy / guides.NPM / "package.json", lambda value: value["dependencies"].update({"left-pad": "*"}))
    found, = guides.check(copy)
    assert "left-pad is not in the lockfile" in found
    change(copy / guides.NPM / "package-lock.json",
           lambda value: value["packages"].update({"node_modules/left-pad": {"version": "1.3.0"}}))
    found, = guides.check(copy)
    assert "left-pad is in the image and needs one line" in found


def test_advice_to_take_a_package_that_is_gone_is_reported(copy):
    file = copy / guides.FRONTEND_GUIDE
    text = file.read_text(encoding="utf-8")
    name = guides.ADVICE.search(text)[1]
    change(copy / guides.NPM / "package.json", lambda value: (value["dependencies"].pop(name, 0), value["devDependencies"].pop(name, 0)))
    file.write_text(re.sub(rf"^\| `{name}` \| .*\n", "", text, flags=re.MULTILINE), encoding="utf-8")
    assert f"the first tables name {name}, which the image does not offer" in " ".join(guides.check(copy))


def test_a_python_package_can_be_spelled_in_any_way(copy):
    for file, line in (("core-python.in", "Left_Pad\n"), ("core-python.lock", "left-pad==1.3.0\n")):
        with (copy / guides.PYTHON / file).open("a", encoding="utf-8") as out:
            out.write(line)
    found, = guides.check(copy)
    assert "left-pad is in the image and needs one line" in found


def test_the_groups_in_the_manifest_name_what_the_image_has():
    manifest = json.loads((ROOT / guides.NPM / "package.json").read_text(encoding="utf-8"))
    grouped = [name for names in manifest["x-spt-package-groups"].values() for name in names]
    assert sorted(grouped) == sorted({**manifest["dependencies"], **manifest["devDependencies"]})
