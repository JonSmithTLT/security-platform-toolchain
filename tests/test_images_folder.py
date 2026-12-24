"""images/ holds one folder for each image, with the image's name, and nothing else."""

import re
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
# The reader is built in two steps, because its base takes long and seldom changes.
RECIPES = {"ghidra-reader": {"Dockerfile", "Dockerfile.base"}}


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
