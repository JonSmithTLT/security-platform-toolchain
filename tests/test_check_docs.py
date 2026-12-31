"""The pages follow docs/contributing/documentation.md, and the check notices when they do not."""

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("check_docs", ROOT / "scripts/check_docs.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)
PAGE = "native-rocky8"


def problems(text):
    return list(check.check_image_page(PAGE, check.PARTS, text))


def test_the_pages_of_this_repository_follow_the_standard():
    result = subprocess.run([sys.executable, "scripts/check_docs.py"], cwd=ROOT, text=True, capture_output=True)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("old, new, message", [
    ("**Bottom line:** builds", "Builds", "must start with '**Bottom line:**'"),
    ("## Limits\n", "## Notes\n", "the parts must be"),
    ("# native-rocky8\n", "# The build image\n", "the title must be"),
    ("| **Needs** |", "| **Wants** |", "has no 'Needs'"),
    ("```text\n", "```\n", "needs a bash block"),
    ("| **Size** | 1.6 GB, or 600 MB to transfer |", "| **Size** | |", "has no 'Size'"),
    ("mkdir -p $try\n", "rm -rf $try\n", "removes files"),
    ("mkdir -p $try\n", "if true; then rm -rf $try; fi\n", "removes files"),
    ("mkdir -p $try\n", "find $try | xargs rm\n", "removes files"),
    ("mkdir -p $try\n", "find $try -name x -delete\n", "removes files"),
    ("## More\n", "## More\n\n## More\n", "'More' is empty"),
    ("## More\n", "## More\n" + "word " * 1000, "over the limit"),
])
def test_an_image_page_that_breaks_a_rule_is_reported(old, new, message):
    text = (ROOT / check.PAGES / f"{PAGE}.md").read_text(encoding="utf-8")
    assert old in text and not problems(text)
    assert any(message in problem for problem in problems(text.replace(old, new)))


def test_broken_links_are_reported_with_their_line(tmp_path):
    (tmp_path / "a.md").write_text("# A `b` (c)\n\n## Twice\n## Twice\n\n```\n[x](gone.md)\n```\n[ok](#a-b-c) "
                                   "[ok](a.md#twice-1) [ok](https://example.com/x)\n[no](gone.md)\n[no](#twice-2)\n",
                                   encoding="utf-8")
    assert list(check.check_links("a.md", tmp_path)) == [
        "a.md:10: gone.md does not exist", "a.md:11: #twice-2 names a heading that does not exist"]


def test_a_front_page_that_is_too_long_or_misses_an_image_is_reported(tmp_path):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    front = tmp_path / "README.md"
    front.write_text(text, encoding="utf-8")
    assert not list(check.check_front_page(tmp_path))
    front.write_text(text.replace("**Bottom line:**", "") + "word " * 600, encoding="utf-8")
    assert len(list(check.check_front_page(tmp_path))) == 2
    front.write_text(text.replace(f"{check.PAGES}/{PAGE}.md", "docs/ci.md"), encoding="utf-8")
    assert list(check.check_front_page(tmp_path)) == [f"README.md: does not link to {check.PAGES}/{PAGE}.md"]


@pytest.mark.parametrize("link", ["[x]: gone.md", "[x](<gone away.md>)", "[x](gone.md 'title')", '<a href="gone.md">x</a>',
                                  '<img alt="x" src="gone.png">', "[x](gone%20away.md)"])
def test_every_form_of_a_link_is_checked(tmp_path, link):
    (tmp_path / "a.md").write_text(link + "\n", encoding="utf-8")
    assert len(list(check.check_links("a.md", tmp_path))) == 1


def test_a_version_without_an_entry_and_a_long_entry_are_reported(tmp_path):
    (tmp_path / "docs/releases").mkdir(parents=True)
    for version in ("3.0.0-rc.1", "3.0.0", "3.1.0"):
        (tmp_path / f"docs/releases/v{version}.md").touch()
    log = tmp_path / "CHANGELOG.md"
    log.write_text("# Changelog\n\n## [3.1.0](docs/releases/v3.1.0.md)\n\nShort.\n\n## 3.0.0\n\nIt is 3.0.0-rc.1.\n", encoding="utf-8")
    assert not list(check.check_changelog(tmp_path))
    log.write_text("# Changelog\n\n## [Next](docs/releases/v3.1.0.md)\n\n3.0.0-rc.1 " + "word " * 80, encoding="utf-8")
    missing, also, long = check.check_changelog(tmp_path)
    assert "mention 3.0.0," in missing and "mention 3.1.0," in also and "over the limit of 80" in long


def test_every_image_that_is_packed_or_built_by_make_needs_a_page(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from scripts import testing_pack
    known = {*check.IMAGES, *check.BASES}
    assert set(testing_pack.IMAGES) - {"compilers"} == known  # Two images start from it. Nobody runs it.
    made = re.search(r"^IMAGES +:= (.*)$", (ROOT / "Makefile").read_text(encoding="utf-8"), re.MULTILINE)
    assert set(made[1].split()) <= known


def test_an_image_without_a_page_and_an_unknown_page_are_reported(tmp_path):
    shutil.copytree(ROOT / check.PAGES, tmp_path / check.PAGES)
    (tmp_path / check.PAGES / f"{PAGE}.md").rename(tmp_path / check.PAGES / "other.md")
    found = "\n".join(check.check_images(tmp_path))
    assert "other.md: no image has this name" in found and f"{PAGE}.md: this image has no page" in found


def test_the_output_of_a_first_run_can_have_a_heading_in_it():
    page = "# x\n\n## First run\n\n```bash\necho\n```\n\n```text\n## Bugs: 1\nlast\n```\n\n## Limits\n"
    assert check.first_run(page) == ("echo\n", "## Bugs: 1\nlast\n")
    assert check.first_run(page.replace("```text", "```")) is None


@pytest.mark.parametrize("command, code", [("echo good", 0), ("echo bad", 1), ("echo good; exit 3", 1),
                                           ("echo good; false", 1), ("false; echo good", 1), ("false | cat; echo good", 1), ("echo good; cd /", 0),
                                           ("mkdir ~/once; echo good", 1), ("[[ $- != *e* ]] || echo good", 1),
                                           ("cat docs/images/x.md | tail -n 2; cd /", 1)])
def test_a_first_run_must_print_what_the_page_shows(tmp_path, monkeypatch, command, code):
    (tmp_path / check.PAGES).mkdir(parents=True)
    (tmp_path / check.PAGES / "x.md").write_text(
        f"# x\n\n## First run\n\n```bash\n{command}\n```\n\nEnds with:\n\n```text\n...\ngood\n```\n", encoding="utf-8")
    monkeypatch.setattr(check, "ROOT", tmp_path)
    assert check.run_page("x") == code
