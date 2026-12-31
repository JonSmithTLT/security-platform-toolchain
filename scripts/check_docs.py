#!/usr/bin/env python3
"""Check the pages of this repository against docs/contributing/documentation.md.

Without arguments: links and headings in every tracked page, the parts of each image page, the list of image
pages, and the length limits. With --run NAME: run the first run of docs/images/NAME.md as it stands, and look for
each line of its output block in what it prints. That needs Docker and the loaded image.

Exit status: 0 clean, 1 findings, 2 the check could not run.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
PAGES = "docs/images"
PARTS = ["Use it for", "Get it", "First run", "Use it on your own work", "Read the result", "When it goes wrong",
         "Limits", "More"]
BASE_PARTS = ["Use it for", "Get it", "Build on it", "Limits", "More"]
FACTS = ["Image", "Needs", "Network", "Size"]
# Every image that people get. A base image is never run by itself, so its page is shorter.
IMAGES = dict.fromkeys(("native-rocky8", "scanners", "frontend-node-toolchain", "frontend-browser", "search",
                        "qa-native", "qa-protocol", "ghidra-reader"), PARTS)
BASES = {"tools-base": BASE_PARTS}
WORDS = {"front page": 600, "image page": 1000, "version": 80}

FENCE = re.compile(r"^ *(```+|~~~+).*?^ *\1 *$", re.MULTILINE | re.DOTALL)
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# [text](target "title"), [text](<target with spaces>), [name]: target, <a href="target"> and <img src="target">
LINK = re.compile(r"""\]\(\s*(?:<([^>\n]+)>|([^)\s]+))(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)"""
                  r"""|^ {0,3}\[[^\]^][^\]]*\]:\s+<?([^>\s]+)>?|<(?:a|img)\s[^>]*?(?:href|src)=["']([^"']+)["']""", re.MULTILINE)


def prose(text):
    """The page without its code blocks, with the same line numbers."""
    return FENCE.sub(lambda block: "\n" * block[0].count("\n"), text)


def headings(text):
    return re.findall(r"^(#{1,6}) +(.*?) *#* *$", prose(text), re.MULTILINE)


def anchors(text):
    """The anchors that GitHub gives the headings of a page."""
    seen, found = Counter(), set()
    for _, title in headings(text):
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).lower()
        slug = re.sub(r"[^\w\- ]", "", plain).strip().replace(" ", "-")
        found.add(f"{slug}-{seen[slug]}" if seen[slug] else slug)
        seen[slug] += 1
    return found


def check_links(name, root):
    text = prose((root / name).read_text(encoding="utf-8"))
    for match in LINK.finditer(text):
        target = unquote(next(filter(None, match.groups())))
        if re.match(r"[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
            continue
        path, _, anchor = target.partition("#")
        file = (root / name).parent / path if path else root / name
        line = text.count("\n", 0, match.start()) + 1
        if not file.exists():
            yield f"{name}:{line}: {target} does not exist"
        elif anchor and file.suffix == ".md" and anchor not in anchors(file.read_text(encoding="utf-8")):
            yield f"{name}:{line}: {target} names a heading that does not exist"


def check_image_page(name, parts, text):
    page = f"{PAGES}/{name}.md"
    found = headings(text)
    if not found or found[0] != ("#", name):
        yield f"{page}: the title must be '# {name}'"
    if not re.match(rf"# {re.escape(name)}\n\n\*\*Bottom line:\*\* +\w", text):
        yield f"{page}: the first line after the title must start with '**Bottom line:**'"
    sections = [title for level, title in found if level == "##"]
    if sections != parts:
        yield f"{page}: the parts must be {', '.join(parts)}. They are {', '.join(sections) or 'missing'}"
    for fact in FACTS:
        if not re.search(rf"^\| \*\*{fact}\*\* \| *[^| ]", text, re.MULTILINE):
            yield f"{page}: the table of facts has no '{fact}'"
    for title in parts:
        if re.search(rf"^## {re.escape(title)} *\n\s*(?:^## |\Z)", text, re.MULTILINE):
            yield f"{page}: '{title}' is empty"
    words = len(text.split())
    if words > WORDS["image page"]:
        yield f"{page}: {words} words, over the limit of {WORDS['image page']}"
    if not first_run(text):
        yield f"{page}: 'First run' or 'Build on it' needs a bash block and then a text block with the output"
    elif re.search(r"(?<![\w-])rm\s|\s-delete\b", first_run(text)[0]):
        yield f"{page}: the first run removes files, and the reader may have put some there. Move them aside instead"


def check_front_page(root):
    text = (root / "README.md").read_text(encoding="utf-8")
    if not re.match(r"# .+\n\n\*\*Bottom line:\*\* +\w", text):
        yield "README.md: the first line after the title must start with '**Bottom line:**'"
    words = len(text.split())
    if words > WORDS["front page"]:
        yield f"README.md: {words} words, over the limit of {WORDS['front page']}"
    for name in (*IMAGES, *BASES):
        if f"]({PAGES}/{name}.md)" not in prose(text):
            yield f"README.md: does not link to {PAGES}/{name}.md"


def check_changelog(root):
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    for notes in sorted((root / "docs/releases").glob("v*.md")):
        version = notes.stem[1:]
        if not re.search(rf"(?<![\w.-]){re.escape(version)}(?![\w-]|\.\w)", LINK.sub("]", text)):
            yield f"CHANGELOG.md: does not mention {version}, which has release notes"
    for entry in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
        words = len(LINK.sub("]", entry).split())
        if words > WORDS["version"]:
            yield f"CHANGELOG.md: '{entry.splitlines()[0]}' has {words} words, over the limit of {WORDS['version']}"


def first_run(text):
    """The command and the expected output of a page, or None."""
    # Find the part by its headings only: the output that a page shows can have lines that start with '## ' too.
    outline = prose(text)
    section = re.search(r"^## (?:First run|Build on it) *\n(.*?)(?=^## |\Z)", outline, re.MULTILINE | re.DOTALL)
    if not section:
        return None
    start, end = (outline.count("\n", 0, position) for position in section.span(1))
    part = "".join(text.splitlines(keepends=True)[start:end])
    found = re.search(r"^```bash\n(.*?)^```$.*?^```text\n(.*?)^```$", part, re.MULTILINE | re.DOTALL)
    return found and found.groups()


def check_images(root):
    folder = root / PAGES
    index = (folder / "README.md").read_text(encoding="utf-8")
    known = {**IMAGES, **BASES}
    for page in sorted(folder.glob("*.md")):
        if page.name != "README.md" and page.stem not in known:
            yield f"{PAGES}/{page.name}: no image has this name in {Path(__file__).name}"
    for name, parts in known.items():
        page = folder / f"{name}.md"
        if not page.exists():
            yield f"{PAGES}/{name}.md: this image has no page"
        else:
            yield from check_image_page(name, parts, page.read_text(encoding="utf-8"))
            if f"]({name}.md)" not in index:
                yield f"{PAGES}/README.md: does not list {name}.md"


def not_printed(expected, output):
    """The expected lines that the output does not have, in the same order."""
    missing, position = [], 0
    for line in map(str.strip, expected.splitlines()):
        if line and line != "...":
            found = output.find(line, position)
            if found < 0:
                missing.append(line)
            else:
                position = found + len(line)
    return missing


def run_page(name):
    page = ROOT / PAGES / f"{name}.md"
    found = page.exists() and first_run(page.read_text(encoding="utf-8"))
    if not found:
        print(f"{page} has no first run", file=sys.stderr)
        return 2
    command, expected = found
    with tempfile.TemporaryDirectory(prefix="spt-docs-") as home:
        # Docker keeps its settings in the real home folder.
        env = {**os.environ, "HOME": home}
        env.setdefault("DOCKER_CONFIG", str(Path.home() / ".docker"))
        # Two runs stop at a command that fails, as each visit of the guided setup does. A pasted block keeps going after
        # an error, so for the third one only the output and the last status count.
        # All runs share one shell: a reader may paste it again, in the folder where the first one left them.
        marker = f"spt-docs-{os.urandom(8).hex()}"
        once = f"{command}\nprintf '\\n%s %s\\n' {marker} $?\n"
        script = f"set -eo pipefail\n{once}{once}set +eo pipefail\n{once}"
        result = subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        parts = re.split(rf"^{marker} (\d+)\n", ANSI.sub("", result.stdout), flags=re.MULTILINE)
        runs = [*zip(parts[::2], parts[1::2])]
        for attempt, output, status in ((n, *run) for n, run in enumerate(runs, 1)):
            print(f"==> {name}, run {attempt}\n{output}", end="")
            missing = not_printed(expected, output)
            for line in missing:
                print(f"Not printed, or not in this order: {line}", file=sys.stderr)
            if missing or status != "0":
                print(f"{PAGES}/{name}.md: the first run failed, exit code {status}", file=sys.stderr)
                return 1
        if len(runs) != 3:
            print(f"{parts[-1]}{PAGES}/{name}.md: a command in run {len(runs) + 1} failed, or ended the shell", file=sys.stderr)
            return 1
    print(f"{PAGES}/{name}.md: the first run works as written")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--run", metavar="NAME", help="run the first run of this image page")
    args = parser.parse_args()
    if args.run:
        return run_page(args.run)
    listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.md"], cwd=ROOT,
                            check=True, text=True, stdout=subprocess.PIPE).stdout
    pages = [name for name in listed.split("\0") if name and (ROOT / name).exists()]
    if not pages:
        print("found no pages", file=sys.stderr)
        return 2
    problems = [problem for name in pages for problem in check_links(name, ROOT)]
    problems += check_front_page(ROOT)
    problems += check_changelog(ROOT)
    problems += check_images(ROOT)
    print("\n".join(problems) or f"{len(pages)} pages follow the standard")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
