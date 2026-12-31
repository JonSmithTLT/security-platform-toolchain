"""The scanners, with fixed targets and fixed vulnerability data."""

import json
import os
import random
import string
import subprocess
import zipfile

import job

IMAGE = "scanners"
ROOM = ["--read-only", "--tmpfs", "/tmp:size=2g", "-e", "JOB_ID=regression", "-e", "IMAGE_SCAN_DB_MAX_AGE_DAYS=36500"]


def scan(kit, name, command, target, mounts=(), options=()):
    out = kit.work / f"out-{name}"
    out.mkdir()
    done = job.run(kit.image(IMAGE), command, codes=None, mounts=[(target, "/workspace:ro"), *mounts, (out, "/artifacts")], options=[*ROOM, *options])
    reply = job.answer(json.loads((out / "job-report.json").read_text()))
    kit.measure(name, done, size=job.size_of(out))
    return done["code"], reply, out / "results"


def git(folder, *command):
    # The same names and dates each time, so that each commit has the same number.
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_DEFAULT_HASH": "sha1", "GIT_DEFAULT_REF_FORMAT": "files",
           **{f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in (("NAME", "x"), ("EMAIL", "x@example.invalid"), ("DATE", "2026-01-01T00:00:00Z"))}}
    subprocess.run(["git", "-C", folder, *command], check=True, capture_output=True, env=env)


def secrets(kit):
    """A key that a later commit deletes, and a token in a file outside Git. They are made here, so no scanner of this repository sees them."""
    folder, choose = kit.work / "secrets", random.Random(7)
    (folder / "config").mkdir(parents=True)
    key = "\n".join("".join(choose.choices(string.ascii_letters + string.digits + "+/", k=64)) for _ in range(6))
    dash = "-" * 5
    (folder / "config/deploy.key").write_text(f"{dash}BEGIN RSA PRIVATE KEY{dash}\n{key}\n{dash}END RSA PRIVATE KEY{dash}\n")
    (folder / "main.c").write_text("int main(void) { return 0; }\n")
    git(folder, "init", "-q")
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "Add a key")
    git(folder, "rm", "-q", "config/deploy.key")
    git(folder, "commit", "-qm", "Remove the key")
    (folder / "token.txt").write_text(f"token: ghp_{''.join(choose.choices(string.ascii_letters + string.digits, k=36))}\n")
    code, reply, out = scan(kit, "secrets", "run-secrets", folder)
    found = {f"{row['RuleID']} {row['File']}:{row['StartLine']} {row.get('Commit') or 'not in Git'}" for row in json.loads((out / "secrets/raw/gitleaks.json").read_text())}
    kit.lines("secrets", found, extra={"exit_code": code, "error": reply["error"], "gaps": reply["gaps"]})
    kit.score("secrets", [sum(any(rule in line for line in found) for rule in ("private-key", "github-pat")), 2])


def names_missing(kit, name, tool, folder, right, wanted, mounts=(), options=(), code_of_all=None):
    """The files that the scan names have to be exactly these, with this exit code."""
    code, reply, out = scan(kit, name.replace("/", "-"), f"run-{tool}", folder, mounts, options)
    path = out / tool / "not-scanned.jsonl"
    left = {(row["path"].rstrip("/"), row["code"]) for row in map(json.loads, path.read_text().splitlines())} if path.exists() else set()
    kit.lines(name, {f"{file} {why}" for file, why in left}, extra={"exit_code": code, "error": reply["error"], "gaps": reply["gaps"]})
    checks = [{file for file, _ in left} == right, code == wanted]
    if code_of_all:
        checks.append(bool(left) and all(why == code_of_all for _, why in left))
    return checks, out


def unreadable(kit):
    """A token beside a zip with a password and a folder that nobody may open. A scan has to find the one and name the others."""
    folder, choose = kit.work / "unreadable", random.Random(8)
    closed = folder / "closed"
    closed.mkdir(parents=True)
    (closed / "notes.txt").write_text("nobody reads this\n")
    (folder / "main.c").write_text("int main(void) { return 0; }\n")
    (folder / "token.txt").write_text(f"token: ghp_{''.join(choose.choices(string.ascii_letters + string.digits, k=36))}\n")
    with zipfile.ZipFile(folder / "locked.zip", "w") as archive:
        archive.writestr(zipfile.ZipInfo("inside.txt"), "x" * 100)
    # Python can't write a password. The mark for one in both headers of the file is enough, because then nobody can read it.
    data = bytearray((folder / "locked.zip").read_bytes())
    for name, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.index(name) + flags] |= 1
    (folder / "locked.zip").write_bytes(data)
    closed.chmod(0)

    def ask(name, tool, right, wanted):
        checks, out = names_missing(kit, f"{name}/{tool}", tool, folder, right, wanted, code_of_all="LEFT_OUT" if name == "left-out" else None)
        raw = out / "secrets/raw/gitleaks.json"
        if wanted == 10:
            checks.append(raw.exists() and any(row["RuleID"].startswith("github-pat") and row["File"].endswith("token.txt") for row in json.loads(raw.read_text())))
        kit.score(f"{name}/{tool}", [sum(checks), len(checks)])

    try:
        ask("unreadable", "secrets", {"closed", "locked.zip"}, 10)
        ask("unreadable", "sbom", {"closed", "locked.zip"}, 30)
        # The same without the token, and with a list of what to leave out. Then nothing is wrong, and the result still says what is missing.
        (folder / "token.txt").unlink()
        (folder / ".spt-scan-exclude").write_text("# known\nclosed/\nlocked.zip\n")
        for tool in ("secrets", "sbom"):
            ask("left-out", tool, {"closed", "locked.zip"}, 0)
    finally:
        closed.chmod(0o755)


def damaged(kit, grype, osv):
    """Files that are broken, beside good ones. A scan that passes over them in silence looks clean, and is not."""
    folder = kit.work / "damaged"
    (folder / "lib").mkdir(parents=True)
    with zipfile.ZipFile(folder / "lib/good.jar", "w") as archive:
        archive.writestr(zipfile.ZipInfo("META-INF/MANIFEST.MF"), "Manifest-Version: 1.0\nImplementation-Title: sample-lib\nImplementation-Version: 1.0\n")
    (folder / "lib/cut.jar").write_bytes((folder / "lib/good.jar").read_bytes()[:100])

    checks, out = names_missing(kit, "damaged/sbom", "sbom", folder, {"lib/cut.jar"}, 30)
    raw = out / "sbom/raw/sbom.cyclonedx.json"
    checks.append(raw.exists() and any((row["type"], row["name"]) == ("library", "good") for row in json.loads(raw.read_text()).get("components", [])))
    kit.score("damaged/sbom", [sum(checks), len(checks)])

    checks, _ = names_missing(kit, "damaged/image-scanner", "image-scanner", folder, {"lib/cut.jar"}, 30, [grype])
    kit.score("damaged/image-scanner", [sum(checks), len(checks)])
    # The same with a package that has a known fault. The scan has to report it, and still name the broken file.
    (folder / "requirements.txt").write_text("requests==2.31.0\n")
    checks, out = names_missing(kit, "damaged/image-scanner-finds", "image-scanner", folder, {"lib/cut.jar"}, 10, [grype])
    raw = out / "image-scanner/raw/grype.json"
    found = {row["vulnerability"]["id"] for row in json.loads(raw.read_text())["matches"]} if raw.exists() else set()
    checks.append(bool(found))
    kit.lines("damaged/image-scanner-finds/ids", found)
    kit.score("damaged/image-scanner-finds", [sum(checks), len(checks)])

    # These two have no mark that says what they are, and Git takes the second for text. Only the history has them.
    folder = kit.work / "damaged-history"
    folder.mkdir()
    (folder / "main.c").write_text("int main(void) { return 0; }\n")
    with zipfile.ZipFile(folder / "all.zip", "w") as archive:
        archive.writestr(zipfile.ZipInfo("app.tar.br"), b"\x8b\x01\x80\xc1")
    (folder / "log.zz").write_bytes(b"\x78\x9c\x01\xc1")
    git(folder, "init", "-q")
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "Add the archives")
    git(folder, "rm", "-q", "all.zip", "log.zz")
    git(folder, "commit", "-qm", "Remove the archives")
    checks, _ = names_missing(kit, "damaged/secrets", "secrets", folder, {"all.zip!app.tar.br", "log.zz"}, 30)
    kit.score("damaged/secrets", [sum(checks), len(checks)])

    # The list names a broken lockfile and a good one. What the good one has is still an answer.
    folder = kit.work / "damaged-lockfile"
    folder.mkdir()
    (folder / "broken.lock").write_text('{"lockfileVersion": 3, "packages": {\n')
    (folder / "app.lock").write_text("requests==2.19.0\n")
    checks, out = names_missing(kit, "damaged/osv-scanner", "osv-scanner", folder, {"broken.lock"}, 10, [osv],
                                ["-e", "OSV_LOCKFILES=package-lock.json:broken.lock,requirements.txt:app.lock"])
    path = out / "osv-scanner/tool-result.json"
    found = json.loads(path.read_text())["findings"] if path.exists() else []
    checks.append(bool(found) and all(row["location"]["file"] == "app.lock" for row in found))
    kit.lines("damaged/osv-scanner/ids", {row["id"] for row in found})
    kit.score("damaged/osv-scanner", [sum(checks), len(checks)])


def packages(kit):
    for target in ("lockfiles", "system"):
        code, reply, out = scan(kit, f"sbom-{target}", "run-sbom", kit.input(f"scan/{target}"))
        listed = json.loads((out / "sbom/raw/sbom.cyclonedx.json").read_text())["components"]
        kit.lines(f"sbom/{target}", {f"{row['type']} {row['name']} {row.get('version')} {row.get('purl')}" for row in listed},
                  extra={"exit_code": code, "error": reply["error"]})


def vulnerabilities(kit):
    data = kit.work / "grype"
    data.mkdir()
    done = job.run(kit.image(IMAGE), "import-grype-db", "/in", mounts=[(kit.input("data/grype-db"), "/in:ro"), (data, "/grype-db")], options=ROOM)
    kit.measure("import-grype-db", done)
    for tool, target, mount in (("image-scanner", "lockfiles", (data, "/grype-db:ro")), ("image-scanner", "system", (data, "/grype-db:ro")),
                                ("osv-scanner", "lockfiles", (kit.input("data/osv"), "/osv-db:ro"))):
        code, reply, out = scan(kit, f"{tool}-{target}", f"run-{tool}", kit.input(f"scan/{target}"), [mount])
        told = json.loads((out / tool / "tool-result.json").read_text())
        if tool == "image-scanner":
            found = {f"{row['vulnerability']['id']} {row['vulnerability']['severity']} {row['artifact']['name']} {row['artifact']['version']} "
                     f"fixed in {row['vulnerability']['fix']['versions']}" for row in json.loads((out / tool / "raw/grype.json").read_text())["matches"]}
        else:
            found = {f"{row['id']} {row['severity']}" for row in told["findings"]}
        kit.lines(f"{tool}/{target}", found, extra={"exit_code": code, "error": reply["error"], "summary": told["summary"], "fixable": told.get("fixable")})
    damaged(kit, (data, "/grype-db:ro"), (kit.input("data/osv"), "/osv-db:ro"))


def everything(kit):
    for part in (secrets, unreadable, packages, vulnerabilities):
        part(kit)


PARTS = {"scan": everything}
