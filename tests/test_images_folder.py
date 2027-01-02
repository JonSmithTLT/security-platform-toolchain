"""images/ holds one folder for each image, with the image's name, and nothing else. The guide of a folder names all of it."""

import fnmatch
import re
import subprocess
from pathlib import Path

import pytest

from commands.ghidra_reader import build as ghidra_build


ROOT = Path(__file__).resolve().parents[1]
# Dockerfile.replace puts a user's own Ghidra into the finished image: scripts/replace_ghidra.py. What two images share on
# top of the base is beside the recipe of the base.
RECIPES = {"ghidra-reader": {"Dockerfile", "Dockerfile.replace"},
           "tools-base": {"Dockerfile", "Dockerfile.compilers", "Dockerfile.node"}}


def test_every_folder_in_images_is_an_image_with_a_page():
    tracked = subprocess.run(["git", "ls-files", "images", "docs/images"], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout.splitlines()
    images, recipes = {}, {}
    for name in tracked:
        folder, *rest = name.removeprefix("images/").split("/")
        if name.startswith("images/") and rest:
            images.setdefault(folder, set()).add("/".join(rest))
            if rest[-1].startswith("Dockerfile"):
                recipes.setdefault(folder, set()).add("/".join(rest))
    assert images
    assert [name for name in tracked if name.count("/") == 1 and name.startswith("images/")] == ["images/README.md"]
    assert recipes == {folder: RECIPES.get(folder, {"Dockerfile"}) for folder in images}, "a folder here is an image"
    assert all("README.md" in files for files in images.values())
    pages = {Path(name).stem for name in tracked if name.startswith("docs/images/")} - {"README"}
    assert pages == set(images), "name the folder after its image, and give the image a page"
    index = (ROOT / "images/README.md").read_text(encoding="utf-8")
    assert sorted(re.findall(r"\]\(([\w-]+)/README\.md\)", index)) == sorted(images)


@pytest.mark.parametrize("folder", ["scripts", "commands", "examples", "mcp-servers", "tests", "tests/containers"])
def test_the_guide_of_a_folder_names_what_is_in_it(folder):
    tracked = subprocess.run(["git", "ls-files", folder], cwd=ROOT, check=True, capture_output=True, text=True).stdout.splitlines()
    parts = [name.removeprefix(f"{folder}/").partition("/") for name in tracked]
    there = {name + slash for name, slash, _ in parts} - {"README.md"}
    guide = (ROOT / folder / "README.md").read_text(encoding="utf-8")
    # The first column. A name can hold a star, as in qa_protocol_*.py.
    named = {name for row in re.findall(r"^\| (`.*?) \|", guide, re.MULTILINE) for name in re.findall(r"`([^`]+)`", row)}
    assert there and named and "*" not in named
    assert not [name for name in sorted(there) if not any(fnmatch.fnmatch(name, one) for one in named)], "no row names these"
    assert not [one for one in sorted(named) if not fnmatch.filter(there, one)], "these are gone"


def test_the_guide_of_the_commands_names_the_right_image():
    held = {}
    for recipe in (ROOT / "images").glob("*/Dockerfile"):
        text = recipe.read_text(encoding="utf-8").replace("\\\n", " ")
        held[recipe.parent.name] = set(re.findall(r"(?<![\w/])commands/(\w+\.py)", text))
    # The reader's build stages its files itself.
    held["ghidra-reader"] = {name.removeprefix("commands/") for name in ghidra_build.SOURCES if re.fullmatch(r"commands/\w+\.py", name)}
    assert all(held[name] for name in ("native-rocky8", "qa-native", "qa-protocol", "search", "ghidra-reader"))
    rows = re.findall(r"^\| (`.*?) \| (.*?) \|", (ROOT / "commands/README.md").read_text(encoding="utf-8"), re.MULTILINE)
    exact = {name for files, _ in rows for name in re.findall(r"`([^`*]+)`", files)}
    for path in (ROOT / "commands").glob("*.py"):
        # A row with the whole name goes before one with a star.
        said = [set(re.findall(r"`([^`]+)`", images)) for files, images in rows for one in re.findall(r"`([^`]+)`", files)
                if (one == path.name if path.name in exact else fnmatch.fnmatch(path.name, one))]
        assert said == [{image for image, names in held.items() if path.name in names}], path.name


def test_every_make_command_on_a_page_exists():
    # One rule can have several names.
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    old = re.search(r"^FRONTEND_OLD_NAMES +:= (.+)$", makefile, re.MULTILINE).group(1)
    rules = re.findall(r"^([a-z][\w -]*):(?!=)", makefile.replace("$(FRONTEND_OLD_NAMES):", f"{old}:"), re.MULTILINE)
    targets = {name for rule in rules for name in rule.split()} | {"install"}   # The reader's own project has that one.
    pages = subprocess.run(["git", "ls-files", "*.md"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.splitlines()
    wrong = []
    for page in pages:
        if page.startswith("MIGRATING"):   # It names the commands that are gone.
            continue
        named = re.findall(r"(?:^|`)make ([a-z][\w-]*)", (ROOT / page).read_text(encoding="utf-8"), re.MULTILINE)
        wrong += [f"{page}: make {name}" for name in named if name not in targets]
    assert len(targets) > 20 and not wrong
