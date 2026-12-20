#!/usr/bin/env python3
"""Check a preloaded GitNexus image on a private, disposable two-commit project."""

import argparse
import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from . import gitnexus_mcp as mcp
else:
    import gitnexus_mcp as mcp


require = mcp.require
ANALYZE_ARGS = "--skip-agents-md --name " + mcp.REPOSITORY
# Hash actual installed files. The CLI and MCP use different extension loaders.
ADAPTERS = {
    "lbug-adapter": "ed96df918cb998a357d6f0f99463bb6c6391e8328442ecffbc7e540078bc1151",
    "pool-adapter": "52819f3ec7e60a162d05f947b06dad84fbe9867bd6504d173a540f448726a4bb",
}
PROFILE_JS = """
const root = '/usr/local/lib/node_modules/gitnexus/';
const version = dir => require(root + dir + 'package.json').version;
const adapters = {};
for (const file of ['pool-adapter', 'lbug-adapter']) {
    const src = require('fs').readFileSync(root + 'dist/core/lbug/' + file + '.js');
    adapters[file] = require('crypto').createHash('sha256').update(src).digest('hex');
}
console.log(JSON.stringify({gitnexus: version(''), ladybug: version('node_modules/@ladybugdb/core/'),
                            node: process.version, adapters, uid: process.getuid(), gid: process.getgid()}));
"""
CALLEES = ("scale_reading", "offset_reading")
SAMPLE = """/* Small meter fixture. */
int scale_reading(int x) {
    return x * 2;
}

int offset_reading(int x) {
    return x + 4;
}

int meter_report(int x) {
    return CALLEE(x);
}
"""


def git(repo, *args):
    """Use only the fixture. Do not inherit user hooks, configuration or author data."""
    date = "2025-01-01T00:00:00Z"
    env = dict(PATH=os.environ["PATH"], GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS="0", GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    return subprocess.run(
        ["git", "-c", "user.name=Example", "-c", "user.email=example@example.invalid",
         "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=repo, env=env, check=True, capture_output=True, text=True, timeout=15,
    ).stdout.strip()


def history(root):
    original = root / "original"
    original.mkdir()
    git(original, "init", "-q")
    git(original, "symbolic-ref", "HEAD", "refs/heads/main")
    (original / "src").mkdir()
    (original / ".gitignore").write_text(".gitnexus\n")
    (original / mcp.DECOY).write_text("/* Same name, different file. */\nint meter_report(int x) {\n    return x;\n}\n")
    commits = []
    for name in CALLEES:
        (original / mcp.SOURCE).write_text(SAMPLE.replace("CALLEE", name))
        git(original, "add", "--all")
        git(original, "commit", "-qm", name)
        commits.append(git(original, "rev-parse", "HEAD"))
    git(original, "bundle", "create", str(root / "meter.bundle"), "refs/heads/main")
    return commits


def prepare(folder, commit):
    project = folder / "project"
    project.mkdir(parents=True, mode=0o700)
    git(project, "init", "-q")
    git(project, "fetch", "-q", "--no-tags", str(folder.parent / "meter.bundle"), "refs/heads/main")
    git(project, "checkout", "-q", "--detach", commit)
    (project / ".gitnexus").mkdir()


def citation(project, commit, path, name):
    blob = git(project, "rev-parse", f"{commit}:{path}")
    lines = git(project, "cat-file", "blob", blob).splitlines()
    start = lines.index(f"int {name}(int x) {{")
    end = lines.index("}", start)
    return dict(name=name, path=path, blob=blob, first_line=start + 1, last_line=end + 1)


def owner(path):
    info = path.lstat()
    require(not path.is_symlink() and (info.st_uid, info.st_gid) == (os.getuid(), os.getgid()), "HOST_OWNER")
    return info


def digest(path):
    owner(path)
    require(path.is_file(), "BAD_STATE_FILE")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    info = owner(path)
    require(path.is_file() and 0 < info.st_size <= 1024 * 1024, "BAD_METADATA")
    return json.loads(path.read_bytes(), object_pairs_hook=mcp.unique)


def save(path, obj):
    stage = path.with_suffix(".partial")
    with stage.open("x", encoding="utf-8") as stream:
        json.dump(obj, stream, sort_keys=True, indent=2)
        stream.write("\n")
    stage.replace(path)


def snapshot(folder, commit, profile, repository):
    """Bind the real index and the separate provider registry to an exact clean worktree."""
    project, index, registry = folder / "project", folder / "index", folder / "registry"
    require(git(project, "rev-parse", "HEAD") == commit, "STALE_COMMIT")
    require(not git(project, "status", "--porcelain", "--ignored", "-uall"), "DIRTY_PROJECT")
    require((registry / "registry.json").is_file(), "MISSING_REGISTRY")
    require((index / "meta.json").is_file() and (index / "lbug").exists(), "MISSING_INDEX")
    rows, meta = read(registry / "registry.json"), read(index / "meta.json")
    require(isinstance(rows, list) and len(rows) == 1, "WRONG_REGISTRY")
    entry = rows[0]
    require(meta["repoPath"] == entry["path"] == mcp.TARGET and entry["name"] == repository
            and entry["storagePath"] == mcp.TARGET + "/.gitnexus"
            and meta["lastCommit"] == entry["lastCommit"] == commit
            and meta["indexedAt"] == entry["indexedAt"] and meta["indexedAt"]
            and meta["stats"]["nodes"] > 0 and meta["stats"]["edges"] > 0, "STALE_REGISTRY")
    identity = owner(project)
    return dict(commit=commit, tree=git(project, "rev-parse", "HEAD^{tree}"),
                worktree=[identity.st_dev, identity.st_ino], indexed_at=meta["indexedAt"], profile=profile,
                **state_files(folder))


def state_files(folder):
    """Fingerprint the registry and database independently of their mount location."""
    files = {}
    registry, index = folder / "registry", folder / "index"
    for root in (registry, index):
        owner(root)
        for path in root.rglob("*"):
            info = owner(path)
            if not path.is_dir():
                files[str(path.relative_to(folder))] = [info.st_size, digest(path)]
    require(any(size and (key == "index/lbug" or key.startswith("index/lbug/"))
                for key, (size, _) in files.items()), "EMPTY_INDEX")
    return dict(state_sha256=hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
                bytes=sum(size for size, _ in files.values()))


def generation(folder, commit, profile):
    """Add the meter fixture's independent controls to the shared generation."""
    base = snapshot(folder, commit, profile, mcp.REPOSITORY)
    project = folder / "project"
    text = git(project, "show", f"{commit}:{mcp.SOURCE}")
    target, = (name for name in CALLEES if f"return {name}(x);" in text)
    return dict(**base,
                caller=citation(project, commit, mcp.SOURCE, mcp.CALLER),
                callee=citation(project, commit, mcp.SOURCE, target),
                decoy=citation(project, commit, mcp.DECOY, mcp.CALLER))


def approved(folder, commit, profile):
    receipt = folder / "verified.json"
    require(receipt.is_file(), "UNVERIFIED_GENERATION")
    expected = read(receipt)
    require(expected["profile"] == profile, "WRONG_PROFILE")
    current = generation(folder, commit, profile)
    require(current["worktree"] == expected["worktree"], "WRONG_PROJECT")
    require(current == expected, "STATE_CHANGED")
    return current


def command(engine, *, mismatch=False):
    uid, gid = (1001, 1001) if engine == "podman" else (os.getuid(), os.getgid())
    mapping = ["--userns=keep-id:uid=1001,gid=1001"] if engine == "podman" else []
    if mismatch:
        uid = gid = 65534 if uid != 65534 else 65533
    return [engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec",
            *mapping, "--user", f"{uid}:{gid}"]


def profile_for(engine, image):
    require(image and not image.startswith("-") and not any(c.isspace() for c in image), "BAD_IMAGE")
    check = subprocess.run([engine, "image", "inspect", image], capture_output=True, timeout=30)
    require(check.returncode == 0, "IMAGE_UNAVAILABLE")
    inspected, = json.loads(check.stdout)
    identifier = (inspected.get("Id") or inspected["ID"]).removeprefix("sha256:")
    require(re.fullmatch("[a-f0-9]{64}", identifier), "BAD_IMAGE_ID")
    if re.fullmatch("(sha256:)?[a-f0-9]{64}", image):
        require(image.removeprefix("sha256:") == identifier, "WRONG_PROFILE")
    result = subprocess.run([*command(engine), "--entrypoint", "node", identifier, "-e", PROFILE_JS],
                            capture_output=True, timeout=30)
    require(result.returncode == 0, "PROVIDER_UNAVAILABLE")
    data = json.loads(result.stdout, object_pairs_hook=mcp.unique)
    require(data["gitnexus"] == mcp.VERSION and data["adapters"] == ADAPTERS, "CHECK_OFFLINE_PATCH")
    ids = (1001, 1001) if engine == "podman" else (os.getuid(), os.getgid())
    require((data["uid"], data["gid"]) == ids, "WRONG_MAPPING")
    return {**data, "engine": engine, "image": identifier, "analyze_args": ANALYZE_ARGS,
            "extensions": "no external bundle", "host_uid": os.getuid(), "host_gid": os.getgid()}


@contextmanager
def invocation(folder, profile, name, *, analyze=False, without_source=False, scratch=None, repository=mcp.REPOSITORY):
    scratch = folder if scratch is None else scratch
    project = folder / "project"
    if without_source:
        # This separate read must resolve the edge without scanning any source.
        require(not analyze, "SOURCE_REQUIRED")
        project = scratch / "empty"
        project.mkdir(mode=0o700)
        (project / ".gitnexus").mkdir()
    out = scratch / name
    out.mkdir(mode=0o700)
    cid = scratch / (name + ".cid")
    access = "rw" if analyze else "ro"
    engine = profile["engine"]
    cmd = [
        *command(engine), "--cidfile", str(cid),
        "-v", f"{project}:{mcp.TARGET}:ro,Z",
        "-v", f"{folder / 'index'}:{mcp.TARGET}/.gitnexus:{access},Z",
        "-v", f"{folder / 'registry'}:/registry:{access},Z",
        "-v", f"{out}:/artifacts:rw,Z",
        "-e", "HOME=/tmp/graph-home", "-e", "GITNEXUS_HOME=/registry",
        "-e", "GITNEXUS_OFFLINE=1", "-e", "SPT_OFFLINE=1", "-e", f"GITNEXUS_TARGET={mcp.TARGET}",
        "-e", "GITNEXUS_FIXTURE_REPO=0", "-e", f"JOB_ID={name}",
    ]
    if analyze:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", repository), "INVALID_REQUEST")
        cmd.extend(["-e", "GITNEXUS_MODE=analyze", "-e", "GITNEXUS_ANALYZE_ARGS=--skip-agents-md --name " + repository])
    else:
        cmd.extend(["-i", "-e", "GITNEXUS_MODE=mcp"])
    with cleanup(engine, cid), (scratch / (name + ".log")).open("xb") as log:
        yield [*cmd, profile["image"]], log


@contextmanager
def cleanup(engine, cid):
    try:
        yield
    finally:
        # A killed client can leave its container running. Only target this launch.
        if cid.is_file():
            identifier = cid.read_text().strip()
            if re.fullmatch("[a-f0-9]{64}", identifier):
                subprocess.run([engine, "rm", "--force", identifier], timeout=30, capture_output=True)


def check_analysis(path):
    """A failed analyzer can still leave both registry and index files."""
    require(path.is_file(), "CHECK_BUILD_REPORT")
    report = read(path)
    require(isinstance(report, dict) and isinstance(report.get("job_id"), str) and report["job_id"]
            and report.get("tool") == "gitnexus" and report.get("mode") == "analyze"
            and report.get("status") == "success" and type(report.get("exit_code")) is int
            and report["exit_code"] == 0 and report.get("index_present") is True, "CHECK_BUILD_REPORT")
    return report


def build_index(folder, profile, repository):
    (folder / "index").mkdir()
    (folder / "registry").mkdir()
    with invocation(folder, profile, "build", analyze=True, repository=repository) as (cmd, log):
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=180, stdout=log, stderr=log)
    require(result.returncode == 0, "ANALYSIS_FAILED")
    require(check_analysis(folder / "build/job-report.json")["job_id"] == "build", "CHECK_BUILD_REPORT")


def analyze(folder, commit, profile):
    build_index(folder, profile, mcp.REPOSITORY)
    return generation(folder, commit, profile)


def visit(folder, receipt, name, *, without_source=False):
    commit, profile = receipt["commit"], receipt["profile"]
    require(receipt == generation(folder, commit, profile), "STATE_CHANGED")
    with invocation(folder, profile, name, without_source=without_source) as (cmd, log):
        edge = asyncio.run(mcp.inspect_graph(cmd, receipt, log))
    require(receipt == generation(folder, commit, profile), "READER_MUTATED_STATE")
    save(folder / (name + ".json"), edge)
    return edge


def reject(reason, folder, commit, profile):
    try:
        approved(folder, commit, profile)
    except mcp.Failed as exc:
        require(str(exc) == reason, "UNEXPECTED_REFUSAL")
        return reason
    raise mcp.Failed("ACCEPTED_" + reason)


def controls(folder, first, second, profile):
    """Prove a refusal before dispatch. Only the generated trial files are changed."""
    rejected = [reject("STALE_COMMIT", folder, second, profile),
                reject("WRONG_PROFILE", folder, first, {**profile, "analyze_args": "--different"})]
    note = folder / "project/local.c"
    with note.open("x") as stream:
        stream.write("/* local draft */\n")
    try:
        rejected.append(reject("DIRTY_PROJECT", folder, first, profile))
    finally:
        note.unlink()
    for part, reason in [("index", "MISSING_INDEX"), ("registry", "MISSING_REGISTRY")]:
        source, moved = folder / part, folder / (part + ".held")
        source.rename(moved)
        try:
            rejected.append(reject(reason, folder, first, profile))
        finally:
            moved.rename(source)
    return rejected


def restore(root, first, profile, original):
    """Exercise a fresh tree plus a separate copy of the registry and archived index."""
    restored = root / "restored"
    prepare(restored, first)
    shutil.copytree(root / "a/build/results/gitnexus/raw/gitnexus-index", restored / "index")
    shutil.copytree(root / "a/registry", restored / "registry")
    save(restored / "verified.json", original)
    reject("WRONG_PROJECT", restored, first, profile)
    candidate = generation(restored, first, profile)
    require(candidate == {**original, "worktree": candidate["worktree"]}, "RESTORE_CHANGED")
    edge = visit(restored, candidate, "restored")
    save(restored / "verified.json", candidate)
    return edge


def qualify(engine, image, root):
    started = time.monotonic()
    profile = profile_for(engine, image)
    first, second = history(root)
    bundle = digest(root / "meter.bundle")
    a, b = root / "a", root / "b"
    prepare(a, first)
    prepare(b, second)
    mismatch = subprocess.run([
        *command(engine, mismatch=True), "-v", f"{a / 'project'}:/input:ro,Z", "--entrypoint", "/bin/sh",
        profile["image"], "-c", 'test "$(id -u)" != 0 && test ! -r /input/src/meter.c && echo denied',
    ], capture_output=True, timeout=30)
    require(mismatch.returncode == 0 and mismatch.stdout.strip() == b"denied", "MISMATCH_CONTROL")

    original = analyze(a, first, profile)
    edge = visit(a, original, "first")
    save(a / "verified.json", original)
    expendable = a / "build/results/gitnexus/reports/gitnexus-summary.md"
    owner(expendable)
    with expendable.open("ab") as stream:
        stream.write(b"\nHost edit\n")
    expendable.unlink()
    require(visit(a, approved(a, first, profile), "replacement") == edge, "REOPEN_CHANGED")
    require(visit(a, approved(a, first, profile), "index-only", without_source=True) == edge,
            "INDEX_ONLY_CHANGED")
    rejected = controls(a, first, second, profile)
    require(restore(root, first, profile, original) == edge, "RESTORE_WRONG_EDGE")

    replacement = analyze(b, second, profile)
    # Stop short of publication. Reopen A even with a complete unverified B on disk.
    rejected.append(reject("UNVERIFIED_GENERATION", b, second, profile))
    require(visit(a, approved(a, first, profile), "rollback") == edge, "ROLLBACK_CHANGED")
    changed = visit(b, replacement, "candidate")
    require(changed["to"]["name"] != edge["to"]["name"], "STALE_EDGE")
    save(b / "verified.json", replacement)
    require(bundle == digest(root / "meter.bundle") and not git(root / "original", "status", "--porcelain"),
            "SOURCE_CHANGED")
    result = dict(profile=profile, bundle_sha256=bundle, commits=[first, second], first=edge, second=changed,
                  generations=[original["state_sha256"], replacement["state_sha256"]],
                  refused=rejected + ["WRONG_PROJECT"], restored=True, operator_mismatch_refused=True,
                  without_source=True,
                  elapsed_seconds=round(time.monotonic() - started, 3))
    save(root / "result.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private directory")
    parser.add_argument("image", help="trusted preloaded SPT GitNexus image")
    args = parser.parse_args()
    try:
        require(os.getuid() != 0, "USE_NON_ROOT")
        output = args.output.resolve()
        require(not args.output.is_symlink() and ":" not in str(output) and not output.exists(), "NEW_OUTPUT_REQUIRED")
        output.mkdir(mode=0o700)
        result = qualify(args.engine, args.image, output)
    except mcp.Failed as exc:
        reason = str(exc)
    except (subprocess.TimeoutExpired, TimeoutError):
        reason = "TIMEOUT"
    except (OSError, subprocess.SubprocessError):
        reason = "CHECK_ENGINE_GIT_AND_PATHS"
    except (ValueError, KeyError, AttributeError, IndexError, TypeError):
        reason = "CHECK_PROVIDER_OUTPUT"
    else:
        print(json.dumps(dict(status="ok", result=result, error=None)))
        return 0
    unavailable = reason in ("IMAGE_UNAVAILABLE", "PROVIDER_UNAVAILABLE")
    print(json.dumps(dict(status="unverified" if unavailable else "error", result=None, error={"code": reason})))
    return 2 if unavailable else 1


if __name__ == "__main__":
    raise SystemExit(main())
