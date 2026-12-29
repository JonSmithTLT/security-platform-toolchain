#!/usr/bin/env -S python3.12 -I -B
"""Turn an SPT pack into the files of a release page on GitHub: python3.12 scripts/release_files.py PACK OUTPUT

A page has no folders and takes no file of 2 GiB. So the pack becomes one tar in parts, next to a list of their
checksums and spt-init.sh, which finds, checks and unpacks them and starts the setup. RELEASE-NOTES.md is the text of the page: docs/releases/VERSION.md, which ends with
its part about the files, and then the list of them and the contents of the pack. This publishes nothing.
"""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import testing_pack  # noqa: E402  # -I leaves the folder of the script out of the path.

PAGE = "https://github.com/JonSmithTLT/security-platform-toolchain"
LINK = re.compile(r"\]\((?![a-z]+:|#)([^)\s]+)\)")


def absolute(text, page, tag):
    """The links of a page in the repository, as they work on the page of a release."""
    def link(match):
        path, mark, anchor = match[1].partition("#")
        target = (page.parent / path).resolve()
        view = "tree" if target.is_dir() else "blob"
        return f"]({PAGE}/{view}/{tag}/{target.relative_to(ROOT)}{mark}{anchor})"

    return LINK.sub(link, text)


def section(path, title):
    """A Markdown file of the pack, as a part of the notes."""
    body = path.read_text(encoding="utf-8").split("\n", 1)[1]
    return f"## {title}\n{re.sub(r'^#', '##', body, flags=re.MULTILINE)}"


def release_files(pack, output, split):
    if not pack.name.startswith("spt-") or not testing_pack.kind(pack.name[4:]).startswith("Release"):
        raise testing_pack.Problem(f"{pack.name} is not the folder of a release, such as spt-1.0.0-rc.1.")
    if (pack / "data").exists():
        raise testing_pack.Problem("The pack has the vulnerability data, which is not for a release page. Pack with --data.")
    tag = f"v{pack.name[4:]}"
    page = ROOT / f"docs/releases/{tag}.md"
    if not page.is_file():
        raise testing_pack.Problem(f"There is no {page.relative_to(ROOT)}. Write the notes of this release first.")
    output.mkdir(parents=True)
    with subprocess.Popen(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "-c", "-C", pack.parent,
                           pack.name], stdout=subprocess.PIPE) as source:
        subprocess.run(["split", "-b", str(split), "-d", "-a", "3", "-", output / f"{pack.name}.tar.part-"],
                       stdin=source.stdout, check=True)
        source.stdout.close()
    if source.returncode:
        raise testing_pack.Problem(f"tar could not read all of {pack}.")
    shutil.copyfile(ROOT / "scripts/spt-init.sh", output / "spt-init.sh")
    parts = sorted(output.iterdir())
    sums = output / f"{pack.name}.sha256"
    sums.write_text("".join(f"{testing_pack.digest(part)}  {part.name}\n" for part in parts), encoding="utf-8")
    files = ["| File | Size | SHA-256 |", "|---|---:|---|",
             *(f"| `{path.name}` | {testing_pack.size([path]) if path != sums else 'small'} | `{testing_pack.digest(path)}` |"
               for path in (*parts, sums)), ""]
    # The title of the page says the version already.
    text = absolute(page.read_text(encoding="utf-8").split("\n", 1)[1].lstrip(), page, tag)
    (output / "RELEASE-NOTES.md").write_text("\n".join([
        text, *files, section(pack / "CONTENTS.md", "What is in the pack"),
        section(pack / "reports/README.md", "Packages and known vulnerabilities")]), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pack", type=Path, help="folder that make testing-pack wrote")
    parser.add_argument("output", type=Path, help="new folder for the files")
    parser.add_argument("--split", type=testing_pack.bytes_of, default="1900M", metavar="SIZE",
                        help="largest file (default 1900M)")
    args = parser.parse_args()
    try:
        release_files(args.pack.resolve(), args.output.resolve(), args.split)
    except (testing_pack.Problem, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print((args.output / "RELEASE-NOTES.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
