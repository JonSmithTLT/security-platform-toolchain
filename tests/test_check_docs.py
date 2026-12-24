"""The pages follow docs/contributing/documentation.md, and the check notices when they do not."""

import importlib.util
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
    ("## More\n", "## More\n" + "word " * 900, "over the limit"),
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


def test_an_image_without_a_page_and_an_unknown_page_are_reported(tmp_path):
    shutil.copytree(ROOT / check.PAGES, tmp_path / check.PAGES)
    (tmp_path / check.PAGES / f"{PAGE}.md").rename(tmp_path / check.PAGES / "other.md")
    found = "\n".join(check.check_images(tmp_path))
    assert "other.md: no image has this name" in found and f"{PAGE}.md: this image has no page" in found


def test_the_output_of_a_first_run_can_have_a_heading_in_it():
    page = "# x\n\n## First run\n\n```bash\necho\n```\n\n```text\n## Bugs: 1\nlast\n```\n\n## Limits\n"
    assert check.first_run(page) == ("echo\n", "## Bugs: 1\nlast\n")
    assert check.first_run(page.replace("```text", "```")) is None


@pytest.mark.parametrize("command, code", [("echo good", 0), ("echo bad", 1), ("echo good; exit 3", 1)])
def test_a_first_run_must_print_what_the_page_shows(tmp_path, monkeypatch, command, code):
    (tmp_path / check.PAGES).mkdir(parents=True)
    (tmp_path / check.PAGES / "x.md").write_text(
        f"# x\n\n## First run\n\n```bash\n{command}\n```\n\nEnds with:\n\n```text\n...\ngood\n```\n", encoding="utf-8")
    monkeypatch.setattr(check, "ROOT", tmp_path)
    assert check.run_page("x") == code
