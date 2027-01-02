"""The help of the commands in this image, and what they say about a word that they do not take.

    python3 -I scan_help.py COMMAND                  its help
    python3 -I scan_help.py COMMAND --unknown WORD   one line: the word, what it probably should be, and a call that works

`list-scanners` has the help of the image: all of them, with the usual line for each.
The commands take settings from Docker's -e, not options, so this is where both are written down.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import command_help
from command_help import IN_OUT, in_image

GUIDE = "docs/images/scanners.md"
OUTPUT = ("ARTIFACTS_DIR", "where the results go in the container", "/artifacts")
FOLDER = ("TARGET_REPO", "the folder to scan in the container", "/workspace")
LEAVE_OUT = ("SCAN_EXCLUDE_FILE", "a list of what to leave out, one path or pattern in each line; none: leave out nothing", ".spt-scan-exclude in the scanned folder, if it is there")
CODES = ("Exit code 0: nothing found. 10: something found. 30: nothing found, but not everything could be scanned. 20 and any other: "
         "not scanned. In a pipeline, treat only 0 as clean.")
READ = "Look at results/job-report.json, or let `spt run scan` do all checks and show what they found."
IMAGE_FILE = 'save it first: docker save -o my-image.tar MY_IMAGE'
COMMANDS = {
    "run-secrets": {
        "what": "Looks for passwords, keys and other secrets in a folder, and in its Git history.",
        "calls": [(in_image("scanners", "run-secrets", IN_OUT), "Scan the folder that you are in")],
        "settings": [FOLDER, OUTPUT, LEAVE_OUT, ("SECRETS_MAX_ARCHIVE_DEPTH", "how deep to look into archives that are in archives, 0 to 99", "4"),
                     ("SECRETS_CONFIG", "the rules of Gitleaks", "the ones in the image"), ("SECRETS_TOOLS", "the programs that scan; there is only one", "gitleaks")]},
    "run-osv-scanner": {
        "what": "Looks for known vulnerabilities in the packages that the lockfiles of a folder name.",
        "calls": [(in_image("scanners", "run-osv-scanner", IN_OUT, '-v "$PWD/osv:/osv-db:ro"'), "Scan the folder that you are in, with the OSV data in its folder osv")],
        "settings": [FOLDER, OUTPUT, LEAVE_OUT, ("OSV_LOCKFILES", "more lockfiles, such as requirements.txt:requirements/app.lock, with a comma between them", "none"),
                     ("OSV_EXCLUDE", "folders to skip, with a comma between them", "none"),
                     ("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "where the OSV data is in the container", "/osv-db"),
                     ("OSV_OFFLINE", "only 1: the scan never uses a network", "1")]},
    "run-image-scanner": {
        "what": "Looks for known vulnerabilities in the packages of an image or a folder.",
        "calls": [(in_image("scanners", "run-image-scanner", IN_OUT, '-v "$PWD/grype-db:/grype-db:ro"'),
                   "Scan the folder that you are in, with the Grype database in its folder grype-db"),
                  (in_image("scanners", "run-image-scanner", IN_OUT, '-v "$PWD/grype-db:/grype-db:ro"', "-e IMAGE_SCAN_TARGET=docker-archive:/workspace/my-image.tar"),
                   f"Scan an image ({IMAGE_FILE})")],
        "settings": [("IMAGE_SCAN_TARGET", "what to scan: a folder, docker-archive:FILE.tar or sbom:FILE.json", "/workspace"), OUTPUT, LEAVE_OUT,
                     ("IMAGE_SCAN_DB_WARN_DAYS", "warn if the database is older than this many days", "35"),
                     ("IMAGE_SCAN_DB_MAX_AGE_DAYS", "do not scan if it is older than this", "90"),
                     ("GRYPE_DB_CACHE_DIR", "where the Grype database is in the container", "/grype-db")]},
    "run-sbom": {
        "what": "Writes the list of packages in an image or a folder (an SBOM).",
        "calls": [(in_image("scanners", "run-sbom", IN_OUT), "List the packages in the folder that you are in"),
                  (in_image("scanners", "run-sbom", IN_OUT, "-e TARGET_REPO=docker-archive:/workspace/my-image.tar"), f"List those of an image ({IMAGE_FILE})")],
        "settings": [("TARGET_REPO", "what to read: a folder or docker-archive:FILE.tar", "/workspace"), OUTPUT, LEAVE_OUT,
                     ("SBOM_FORMAT", "cyclonedx-json, cyclonedx-xml, spdx-json or spdx-tag-value", "cyclonedx-json")],
        "codes": "Exit code 0: the list is written. 30: it is written, but not everything could be read. 20 and any other: there is no list.",
        "then": "The list is in results/sbom/. `spt run scan` writes it too, beside the other checks."},
    "import-grype-db": {
        "what": "Prepares a Grype database for run-image-scanner, from the folder that fetch-grype-db.sh wrote.",
        "calls": [(in_image("scanners", "import-grype-db", '-v "$PWD/vulnerability-data/grype-db:/in:ro" -v "$PWD/grype-db:/grype-db"', makes="grype-db"),
                   "Import what is in vulnerability-data/grype-db into the folder grype-db")],
        "takes": ("FOLDER", "where the fetched data is in the container (default: /in)"),
        "settings": [("GRYPE_DB_CACHE_DIR", "where to import it to, in the container", "/grype-db")],
        "codes": "Exit code 0: imported and checked. 1: not imported, and the message says why.",
        "then": "Mount the folder at /grype-db for run-image-scanner."},
}


class Parser(command_help.Parser):
    """A command whose options are settings in the environment."""

    settings = ()

    def _parts(self):
        yield from super()._parts()
        lines = ["Settings, each with -e NAME=VALUE before the image's name"]
        for name, what, default in self.settings:
            lines += command_help.textwrap.wrap(f"{what} (default: {default})", command_help.width(), initial_indent=f"  {name:<26}  ",
                                                subsequent_indent=" " * 30, break_long_words=False, break_on_hyphens=False)
        yield "\n".join(lines)


def parser(name):
    about = COMMANDS[name]
    made = Parser(prog=f"spt-scanners {name}", image=True, description=about["what"], calls=about["calls"], guide=GUIDE, then=about.get("then", READ),
                  epilog=about.get("codes", CODES))
    made.settings = about["settings"]
    if "takes" in about:
        made.add_argument(about["takes"][0], nargs="?", help=about["takes"][1])
    return made


def overview():
    """The commands of the image, for somebody who named none."""
    made = command_help.Parser(prog="spt-scanners", image=True, guide=GUIDE, then="`spt run scan` starts the first four for a project, and keeps the results.",
                               description="Name the check to run after the image:",
                               calls=[(COMMANDS["run-secrets"]["calls"][0][0], "Look for secrets in the folder that you are in"),
                                      (in_image("scanners", "run-secrets --help", makes=None), "Show the whole line of a check, and its settings")])
    commands = made.add_subparsers(dest="command")
    for name, about in COMMANDS.items():
        commands.add_parser(name, help=about["what"][:1].lower() + about["what"][1:].rstrip("."))
    return made


def unknown(name, word):
    """The word, and a call that works. `word` was already made short and printable."""
    settings = [setting for setting, _, _ in COMMANDS[name]["settings"]]
    found, _, value = word.lstrip("-").partition("=")
    found = found.upper().replace("-", "_")
    right = found if found in settings else command_help.near(found, settings)
    hint = f" Did you mean -e {right}={value or 'VALUE'}, before the image's name?" if right else ""
    return f"unknown word after the command: {word}. {name} takes {'one folder and ' if 'takes' in COMMANDS[name] else ''}settings, no options.{hint} This works: {command_help.usual(parser(name))}"


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[2] == "--unknown":
        print(unknown(sys.argv[1], sys.argv[3]))
    else:
        print((overview() if sys.argv[1] == "list-scanners" else parser(sys.argv[1])).format_help(), end="")
