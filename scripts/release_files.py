#!/usr/bin/env -S python3.12 -I -B
"""Turn an SPT pack into the files of a release page on GitHub: python3.12 scripts/release_files.py PACK OUTPUT

A page has no folders and takes no file of 2 GiB. So each archive of the pack becomes a file of its own, and everything
small becomes one more, VERSION-start.tar. Each is a tar that unpacks into the folder of the pack, so people download
only what they need. spt-init.sh, which is
there too, finds, checks and unpacks them and starts the setup. RELEASE-NOTES.md is the text of the page: docs/releases/VERSION.md, which ends with its part about
the files, and then what each job needs, the list of all files with their checksums and the contents of the pack. This
publishes nothing.
"""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))  # -I leaves the folder of the script out of the path.
import first_run  # noqa: E402
import testing_pack  # noqa: E402

PAGE = "https://github.com/JonSmithTLT/security-platform-toolchain"
LIMIT = 2 << 30  # bytes; GitHub takes only smaller files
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


def tar(pack, names, target):
    """Write a tar with these files of the pack, below the name of its folder."""
    if subprocess.run(["tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner", "-c", "-f", target,
                       "-C", pack.parent, *(f"{pack.name}/{name}" for name in names)]).returncode:
        raise testing_pack.Problem(f"tar could not read all of {pack}.")


def jobs(pack, files):
    """The table with the files that each job needs."""
    def total(archives):
        return testing_pack.size([path for archive in archives for path in files[archive]])

    needs = testing_pack.needed(pack)
    rows = []
    for name, (purpose, images, _) in first_run.JOBS.items():
        archives = list(dict.fromkeys(["start", *(f"images/{archive}" for image in images for archive in needs[image])]))
        rows.append(f"| {purpose} (`{name}`) | {', '.join(f'`{archive.split('/')[-1]}`' for archive in archives)} | {total(archives)} |")
    rows.append(f"| Everything | all files | {total(files)} |")
    return ["| To | Files | Download |", "|---|---|---:|", *rows, ""]


def release_files(pack, output):
    if not pack.name.startswith("spt-") or not testing_pack.kind(pack.name[4:]).startswith("Release"):
        raise testing_pack.Problem(f"{pack.name} is not the folder of a release, such as spt-1.0.0-rc.1.")
    if (pack / "data").exists():
        raise testing_pack.Problem("The pack has the vulnerability data, which is not for a release page. Pack with --data.")
    tag = f"v{pack.name[4:]}"
    page = ROOT / f"docs/releases/{tag}.md"
    if not page.is_file():
        raise testing_pack.Problem(f"There is no {page.relative_to(ROOT)}. Write the notes of this release first.")
    output.mkdir(parents=True)
    small, files = [], {"start": [output / f"{pack.name}-start.tar"]}
    for path in sorted(path for path in pack.rglob("*") if path.is_file()):
        name = str(path.relative_to(pack))
        archive, _, part = name.partition(".tar.gz")
        # The tools hold the repository with the guides and the setup, which everybody needs.
        if not name.startswith(("images/", "other/")) or archive == "other/tools":
            small.append(name)
            continue
        target = output / f"{pack.name}-{path.name.partition('.')[0]}{part}.tar"
        if target.exists():
            raise testing_pack.Problem(f"Two archives of {pack} would become {target.name}.")
        tar(pack, [name], target)
        files.setdefault(archive, []).append(target)
    tar(pack, small, *files["start"])
    parts = [path for found in files.values() for path in found]
    for path in parts:
        if path.stat().st_size >= LIMIT:
            raise testing_pack.Problem(f"{path.name} is too large for a release page. Make the pack with a smaller --split.")
    shutil.copyfile(ROOT / "scripts/spt-init.sh", output / "spt-init.sh")
    parts.append(output / "spt-init.sh")
    sums = output / f"{pack.name}.sha256"
    sums.write_text("".join(f"{testing_pack.digest(part)}  {part.name}\n" for part in parts), encoding="utf-8")
    listed = ["| File | Size | SHA-256 |", "|---|---:|---|",
              *(f"| `{path.name}` | {testing_pack.size([path]) if path != sums else 'small'} | `{testing_pack.digest(path)}` |"
                for path in (*parts, sums)), ""]
    # The title of the page says the version already.
    text = absolute(page.read_text(encoding="utf-8").split("\n", 1)[1].lstrip(), page, tag)
    (output / "RELEASE-NOTES.md").write_text("\n".join([
        text, *jobs(pack, files), "### All files\n", *listed, section(pack / "CONTENTS.md", "What is in the pack"),
        section(pack / "reports/README.md", "Packages and known vulnerabilities")]), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pack", type=Path, help="folder that make testing-pack wrote")
    parser.add_argument("output", type=Path, help="new folder for the files")
    args = parser.parse_args()
    try:
        release_files(args.pack.resolve(), args.output.resolve())
    except (testing_pack.Problem, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print((args.output / "RELEASE-NOTES.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
