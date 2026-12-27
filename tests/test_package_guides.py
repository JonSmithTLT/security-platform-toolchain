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


@pytest.mark.parametrize("page, name", [(guides.FRONTEND_GUIDE, "zustand"), (guides.FRONTEND_GUIDE, "@playwright/test"),
                                        (guides.PYTHON_GUIDE, "rich"), (guides.PYTHON_GUIDE, "mcp")])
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


def test_a_package_that_is_new_in_the_image_needs_a_line(copy):
    for file, value in (("package.json", '"zustand": "*", "left-pad": "*"'),
                        ("package-lock.json", '"node_modules/left-pad": {"version": "1.3.0"}, "node_modules/zustand": {')):
        path = copy / guides.NPM / file
        old = value.split(", ")[0] if file == "package.json" else value.split(", ")[1]
        text = path.read_text(encoding="utf-8")
        assert old in text
        path.write_text(text.replace(old, value, 1), encoding="utf-8")
    found, = guides.check(copy)
    assert "left-pad is in the image and needs one line" in found


def test_the_groups_in_the_manifest_name_what_the_image_has():
    manifest = json.loads((ROOT / guides.NPM / "package.json").read_text(encoding="utf-8"))
    grouped = [name for names in manifest["x-spt-package-groups"].values() for name in names]
    assert sorted(grouped) == sorted({**manifest["dependencies"], **manifest["devDependencies"]})
