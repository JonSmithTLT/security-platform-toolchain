"""Test offline FTS with two fresh synthetic GitNexus graphs on a Linux receiver."""

import argparse
import asyncio
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from commands import source_calls, source_readiness, source_search
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver


require = mcp.require
HEX = re.compile("[0-9a-f]{64}")
CORE = "0.15.4"
ABI = "0.15.0"
FILE = "libfts.lbug_extension"
MAX_BYTES = 256 * 1024 * 1024
# The pinned adapter issues LOAD EXTENSION fts by *name*. Check the same
# lookup in an isolated process. A banner or a file listing cannot prove it.
NATIVE_JS = r"""
const fs = require("node:fs");
const lbug = require("/usr/local/lib/node_modules/gitnexus/node_modules/@ladybugdb/core");
async function run() {
    if (process.platform !== "linux" || process.arch !== "x64") return "WRONG_PLATFORM";
    const prepare = process.argv[1] === "prepare";
    const db = new lbug.Database(prepare ? "/candidate/lbug" : ":memory:");
    const conn = new lbug.Connection(db);
    try {
        try {
            await conn.query("LOAD EXTENSION fts");
        } catch (err) {
            return String(err.message).includes("has not been installed")
                ? "FTS_NOT_INSTALLED" : "FTS_LOAD_FAILED";
        }
        const expected = process.argv[2];
        if (expected && !fs.readFileSync("/proc/self/maps", "utf8").split("\n")
                .some(row => row.endsWith(" " + expected))) return "FTS_NOT_MAPPED";
        if (prepare) {
            // GitNexus 1.6.3 core/search/bm25-index.ts creates these lazily.
            for (const table of ["File", "Function", "Class", "Method", "Interface"]) {
                const name = table.toLowerCase() + "_fts";
                await conn.query("CALL CREATE_FTS_INDEX('" + table + "', '" + name +
                    "', ['name', 'content'], stemmer := 'porter')");
            }
        }
        return prepare ? "prepared" : "loaded";
    } finally {
        await conn.close();
        await db.close();
    }
}
run().then(code => console.log(code)).catch(() => { process.exitCode = 1; });
"""


@contextmanager
def regular(path, maximum):
    require(stat.S_ISREG(path.lstat().st_mode), "BAD_BUNDLE_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as data:
        info = os.fstat(data.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, "BAD_BUNDLE_FILE")
        yield data, info.st_size


def stage(bundle, approved, image, directory):
    """Copy precisely one approved binary. Never mount or relabel the supplied directory."""
    require(HEX.fullmatch(approved), "INVALID_REQUEST")
    require(bundle.is_dir() and not bundle.is_symlink(), "MISSING_BUNDLE")
    source = bundle / FILE
    manifest = bundle / "fts.json"
    require(manifest.exists() and source.exists(), "MISSING_BUNDLE")
    with regular(manifest, 4096) as (data, size):
        raw = data.read(size + 1)
        require(len(raw) == size, "BAD_BUNDLE_FILE")
    require(hashlib.sha256(raw).hexdigest() == approved, "UNAPPROVED_MANIFEST")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=mcp.unique)
    except (ValueError, RecursionError):
        raise mcp.Failed("BAD_MANIFEST") from None
    require(isinstance(record, dict) and set(record) == {
        "format", "image", "gitnexus", "ladybug", "abi", "platform", "sha256",
    } and record["format"] == "spt.gitnexus-fts/1"
        and isinstance(record["sha256"], str) and HEX.fullmatch(record["sha256"]), "BAD_MANIFEST")
    require(record["image"] == image and record["gitnexus"] == mcp.VERSION
            and record["ladybug"] == CORE and record["abi"] == ABI
            and record["platform"] in ("linux_amd64", "linux_old_amd64"), "WRONG_PROFILE")
    (directory / "common").mkdir()
    (directory / "fts").mkdir()
    copy = directory / "fts" / FILE
    with regular(source, MAX_BYTES) as (data, size), copy.open("xb") as output:
        while block := data.read(1024 * 1024):
            require(output.tell() + len(block) <= size, "EXTENSION_MISMATCH")
            output.write(block)
        require(output.tell() == size, "EXTENSION_MISMATCH")
    require(receiver.digest(copy) == record["sha256"], "EXTENSION_MISMATCH")
    return {**record, "manifest_sha256": approved, "bytes": size}


def mount(directory, extension):
    if extension is None:
        return [], ""
    receiver.owner(directory)
    receiver.owner(directory / "fts")
    receiver.owner(directory / "common")
    binary = directory / "fts" / FILE
    require(set(directory.iterdir()) == {directory / "fts", directory / "common"}
            and not any((directory / "common").iterdir()) and list(binary.parent.iterdir()) == [binary]
            and receiver.digest(binary) == extension["sha256"], "EXTENSION_MISMATCH")
    slot = f"/tmp/graph-home/.lbdb/extension/{ABI}/{extension['platform']}"
    return ["-v", f"{directory}:{slot}:ro,Z"], f"{slot}/fts/{FILE}"


class NativeExit(mcp.Failed):
    """Only the engine client's status is available. Never infer a signal in the container."""

    def __init__(self, code, returncode):
        super().__init__(code)
        self.returncode = returncode


def native(profile, directory, output, *, prepare=False):
    extension = profile["extensions"]
    flags, expected = mount(directory, extension)
    if prepare:
        require(extension is not None and (output / "index/lbug").is_file(), "CHECK_PREPARATION")
        flags += ["-v", f"{output / 'index'}:/candidate:rw,Z"]
    engine = profile["engine"]
    cid = output / "native.cid"
    cmd = [*receiver.command(engine), "--cidfile", str(cid), *flags, "-e", "HOME=/tmp/graph-home",
           "-e", "SPT_OFFLINE=1", "-e", "GITNEXUS_OFFLINE=1", "--entrypoint", "node",
           profile["image"], "-e", NATIVE_JS, "prepare" if prepare else "probe", expected]
    with receiver.cleanup(engine, cid):
        run = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    if type(run.returncode) is not int or run.returncode != 0:
        raise NativeExit("FTS_PREPARATION_FAILED" if prepare else "NATIVE_PROBE_FAILED", run.returncode)
    codes = ("prepared" if prepare else "loaded", "FTS_NOT_INSTALLED", "FTS_NOT_MAPPED",
             "FTS_LOAD_FAILED", "WRONG_PLATFORM")
    replies = {(code + "\n").encode("ascii"): code for code in codes}
    require(run.stdout in replies, "BAD_PROBE_OUTPUT")
    return replies[run.stdout]


def visit(folder, directory, generation, name, expected, reader):
    """Use a replacement container with only the read-only index and registry, never the checkout."""
    profile = generation["profile"]
    flags, _ = mount(directory, profile["extensions"])
    with tempfile.TemporaryDirectory(dir=folder) as scratch:
        with receiver.invocation(folder, profile, name, without_source=True, scratch=Path(scratch)) as (cmd, log):
            return asyncio.run(mcp.inspect_graph([*cmd[:-1], *flags, cmd[-1]], expected, log, reader=reader))


def trial(folder, directory, commit, profile, progress):
    """Only the disposable candidate can be prepared. The original analyze run is stock."""
    progress.update(commit=commit, stage="checkout")
    receiver.prepare(folder, commit)
    progress["stage"] = "analyze"
    analysis = receiver.analyze(folder, commit, profile)
    if profile["mode"] == "prepared":
        progress["stage"] = "prepare"
        code = native(profile, directory, folder, prepare=True)
        require(code == "prepared", code)
    progress["stage"] = "verify"
    state = receiver.generation(folder, commit, profile)
    require(state == {**analysis, "bytes": state["bytes"], "state_sha256": state["state_sha256"]},
            "METADATA_CHANGED")
    if profile["mode"] == "prepared":
        require(state["state_sha256"] != analysis["state_sha256"], "CHECK_PREPARATION")
    else:
        require(state == analysis, "STATE_CHANGED")
    progress["stage"] = "edge"
    edge = visit(folder, directory, state, "edge", state, mcp.probe)
    require(receiver.generation(folder, commit, profile) == state, "STATE_CHANGED")
    graph = {}
    for label, key in (("caller", "from"), ("callee", "to")):
        cite = state[label]
        graph[label] = dict(name=cite["name"], path=cite["path"], blob=cite["blob"], uid=edge[key]["uid"],
                            line=cite["first_line"], end_line=cite["last_line"])
    expected = ({**state, "repository": mcp.REPOSITORY}, graph)
    progress["stage"] = "keywords"
    try:
        controls, issue = visit(folder, directory, state, "keywords", expected, source_readiness._read)
    except source_calls._FAILURES as exc:
        issue = source_calls._error(exc)["error"]["code"]
        if issue in ("STALE_REGISTRY", "WRONG_REGISTRY", "MCP_VERSION", "EXTENSION_MISMATCH"):
            raise
        controls = []
    require(receiver.generation(folder, commit, profile) == state, "STATE_CHANGED")
    mount(directory, profile["extensions"])
    return dict(commit=commit, analyzed_sha256=analysis["state_sha256"], state_sha256=state["state_sha256"],
                graph=graph, query=dict(status="inconclusive" if issue else "passed", code=issue, controls=controls))


def measure(root, directory, profile):
    """Record only fully checked generations. A failed attempt has no graph evidence."""
    report = dict(profile=profile, native=None, trials=[])
    progress = dict(stage="native")
    try:
        probe = native(profile, directory, root)
        report["native"] = probe
        if probe == "loaded" or (profile["mode"] == "baseline" and probe == "FTS_NOT_INSTALLED"):
            progress["stage"] = "history"
            first, second = receiver.history(root)
            for subdir, commit in (("a", first), ("b", second)):
                completed = trial(root / subdir, directory, commit, profile, progress)
                report["trials"].append(completed)
    except source_calls._FAILURES as exc:
        error = {**source_calls._error(exc)["error"], **progress}
        if isinstance(exc, NativeExit) and type(exc.returncode) is int and -64 <= exc.returncode <= 255:
            error["engine_returncode"] = exc.returncode
        return dict(status="error", result=report, error=error)
    issue = probe if probe != "loaded" else next(
        (t["query"]["code"] for t in report["trials"] if t["query"]["code"]), None)
    return dict(status="partial" if issue else "ok", result=report, error={"code": issue} if issue else None)


def qualify(*, engine, image, output, mode, bundle=None, sha256=None):
    require(engine in ("docker", "podman") and mode in ("baseline", "mounted", "prepared"), "INVALID_REQUEST")
    image = image.removeprefix("sha256:")
    require(HEX.fullmatch(image), "BAD_IMAGE_ID")
    require((bundle is None and sha256 is None) if mode == "baseline" else (bundle and sha256),
            "INVALID_REQUEST")
    require(os.getuid() != 0, "USE_NON_ROOT")
    try:
        root = output.resolve()
    except (RuntimeError, OSError) as exc:
        raise mcp.Failed("NEW_OUTPUT_REQUIRED") from exc
    require(":" not in str(root) and not output.is_symlink() and not root.exists(), "NEW_OUTPUT_REQUIRED")
    root.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        directory = Path(scratch)
        extension = None if mode == "baseline" else stage(bundle, sha256, image, directory)
        profile = receiver.profile_for(engine, image)
        require(profile["image"] == image and profile["ladybug"] == CORE, "WRONG_PROFILE")
        profile.update(extensions=extension, mode=mode)
        reply = measure(root, directory, profile)
    receiver.save(root / "result.json", reply)
    return reply


def main(argv=None):
    parser = source_search.Parser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    parser.add_argument("--engine", choices=("podman", "docker"), required=True, action=source_search.Once)
    parser.add_argument("--mode", choices=("baseline", "mounted", "prepared"), required=True, action=source_search.Once)
    parser.add_argument("--image", required=True, action=source_search.Once, help="trusted full local image ID")
    parser.add_argument("--output", type=Path, required=True, action=source_search.Once, help="new private directory")
    parser.add_argument("--bundle", type=Path, action=source_search.Once, help="directory with fts.json and " + FILE)
    parser.add_argument("--sha256", action=source_search.Once, help="independently trusted fts.json SHA-256")
    try:
        reply = qualify(**vars(parser.parse_args(argv)))
    except source_calls._FAILURES as exc:
        reply = source_calls._error(exc)
    print(source_search._json(reply))
    return {"ok": 0, "partial": 2, "error": 1}[reply["status"]]


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
