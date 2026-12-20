"""Prepare one commit offline or check its approved GitNexus graph and two known queries."""

import argparse
import os
import shutil
import tempfile
import time
from collections import Counter
from pathlib import Path

from commands import source_calls, source_git, source_graph, source_readiness, source_search
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver, qualify_gitnexus_fts as fts


require = mcp.require


def _destination(output, source, bundle):
    try:
        root = Path(output).resolve()
        require(not Path(output).is_symlink() and not root.exists() and root.parent.is_dir()
                and ":" not in str(root) and not root.is_relative_to(source)
                and not root.is_relative_to(Path(bundle).resolve()), "NEW_OUTPUT_REQUIRED")
        for parent in root.parents:
            require(not any(os.path.lexists(parent / name)
                            for name in (".git", ".gitnexus", "prepared.json", "index/lbug", "registry/registry.json")),
                    "NEW_OUTPUT_REQUIRED")
    except (RuntimeError, OSError, ValueError) as exc:
        raise mcp.Failed("NEW_OUTPUT_REQUIRED") from exc
    return root


def _checkout(source, commit, root, scratch):
    """Copy one local commit via a temporary bare view without source refs, config or remotes."""
    coverage = {"bytes": 0, "skipped": Counter()}
    files = dict((path, raw) for path, _, raw in source_git.blobs(
        source, commit, None, coverage, time.monotonic() + source_git.SECONDS))
    require(not any(coverage["skipped"].values()) and all(
        ".gitnexus" not in path.split("/") for path in files), "UNSUPPORTED_TREE")
    require(b".gitnexus" in files.get(".gitignore", b"").splitlines(), "CHECK_GITIGNORE")
    objects = source_git._object_store(source)
    require(not any(c in str(objects) for c in '\r\n"'), "REPOSITORY_UNAVAILABLE")
    view = scratch / "view"
    view.mkdir()
    receiver.git(view, "init", "-q", "--bare")
    (view / "objects/info/alternates").write_text(str(objects) + "\n", encoding="utf-8")
    receiver.git(view, "update-ref", "refs/heads/selected", commit)
    root.mkdir(mode=0o700)
    project = root / "project"
    project.mkdir(mode=0o700)
    receiver.git(project, "init", "-q")
    receiver.git(project, "-c", "protocol.allow=never", "-c", "protocol.file.allow=always",
                 "-c", "fetch.fsckObjects=true", "fetch", "-q", "--no-tags", "--depth=1",
                 "--no-recurse-submodules", str(view), "refs/heads/selected")
    receiver.git(project, "checkout", "-q", "--detach", commit)
    require(receiver.git(project, "rev-parse", "HEAD") == commit and all(
        (project / path).read_bytes() == raw for path, raw in files.items()), "CHECKOUT_CHANGED")
    (project / ".gitnexus").mkdir()


def _profile(repository, engine, image, bundle, sha256, directory):
    require(os.getuid() != 0, "USE_NON_ROOT")
    image = image.removeprefix("sha256:")
    require(engine in ("docker", "podman") and fts.HEX.fullmatch(image), "INVALID_REQUEST")
    directory.mkdir()
    extension = fts.stage(Path(bundle), sha256, image, directory)
    profile = receiver.profile_for(engine, image)
    require(profile["image"] == image and profile["ladybug"] == fts.CORE, "WRONG_PROFILE")
    return {**profile, "mode": "prepared", "extensions": extension,
            "analyze_args": "--skip-agents-md --name " + repository}


def prepare(*, repo, repository, commit, output, engine, image, bundle, sha256):
    """Build a fresh candidate. No active pointer or approval is written."""
    try:
        source_search._request(repo, repository, commit, "x", None, 1)
        require(len(commit) == 40, "SHA1_REQUIRED")
        source = source_git._object_store(repo).parent.parent
        folder = _destination(output, source, bundle)
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="spt-prepare-") as scratch:
            work = Path(scratch)
            directory = work / "extension"
            profile = _profile(repository, engine, image, bundle, sha256, directory)
            _checkout(source, commit, folder, work)
            code = fts.native(profile, directory, work)
            require(code == "loaded", code)
            receiver.build_index(folder, profile, repository)
            before = source_calls._snapshot(folder, repository, commit, profile)
            code = fts.native(profile, directory, folder, prepare=True)
            require(code == "prepared", code)
            candidate = source_calls._snapshot(folder, repository, commit, profile)
            require(candidate["state_sha256"] != before["state_sha256"], "CHECK_PREPARATION")
            mutable = {key: candidate[key] for key in ("bytes", "state_sha256", "generation_sha256")}
            require(candidate == {**before, **mutable}, "METADATA_CHANGED")
            fts.mount(directory, profile["extensions"])
            require(len(source_search._json(candidate)) < source_search.MAX_RESPONSE - 256, "SEARCH_LIMIT")
        receiver.save(folder / "prepared.json", candidate)
        return {"status": "ok", "result": candidate, "error": None}
    except source_calls._FAILURES as exc:
        return source_calls._error(exc)


def _approved(folder, repository, commit, profile, generation):
    receipt = folder / "prepared.json"
    require(receipt.is_file(), "PREPARATION_INCOMPLETE")
    saved = receiver.read(receipt)
    require(saved["generation_sha256"] == generation, "UNAPPROVED_GENERATION")
    require(saved["profile"] == profile, "WRONG_PROFILE")
    current = source_calls._snapshot(folder, repository, commit, profile)
    require(saved == current and current["generation_sha256"] == generation, "STATE_CHANGED")
    return current


def _inspect(folder, work, directory, state, literals):
    # Even a read-only :Z mount can relabel host files. Mount only disposable copies.
    for name in ("index", "registry"):
        shutil.copytree(folder / name, work / name, symlinks=True)

    def verify():
        require(receiver.state_files(work)["state_sha256"] == state["state_sha256"], "STATE_CHANGED")
        fts.mount(directory, state["profile"]["extensions"])

    verify()
    edge = fts.visit(work, directory, state, "edge", (state, literals), source_graph.read)
    verify()
    graph = source_graph.cite(folder / "project", state, literals, edge)
    try:
        controls, issue = fts.visit(work, directory, state, "keywords", (state, graph), source_readiness._read)
    except source_calls._FAILURES as exc:
        issue = source_calls._error(exc)["error"]["code"]
        if issue in ("STALE_REGISTRY", "WRONG_REGISTRY", "MCP_VERSION", "EXTENSION_MISMATCH"):
            raise
        controls = []
    verify()
    return graph, controls, issue


def check(*, repo, repository, commit, engine, image, bundle, sha256, generation,
          caller, caller_path, callee, callee_path):
    """Keep exact Git evidence when graph or keyword checks are inconclusive."""
    reply = source_calls.inspect_pair(repo=repo, repository=repository, commit=commit, caller=caller,
                                      caller_path=caller_path, callee=callee, callee_path=callee_path)
    if reply["error"]:
        return reply
    result = {**reply["result"], "query": {"status": "not_checked", "controls": []}}
    try:
        require(fts.HEX.fullmatch(generation), "INVALID_REQUEST")
        project = source_git._object_store(repo).parent.parent
        require(project.name == "project", "CHECK_GRAPH_LAYOUT")
        folder = project.parent
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="spt-read-") as scratch:
            work = Path(scratch)
            directory = work / "extension"
            profile = _profile(repository, engine, image, bundle, sha256, directory)
            state = _approved(folder, repository, commit, profile, generation)
            graph, controls, issue = _inspect(folder, work, directory, state, reply["result"])
            require(_approved(folder, repository, commit, profile, generation) == state, "STATE_CHANGED")
        query = {"status": "inconclusive" if issue else "passed", "controls": controls}
        full = {**result, "graph": graph, "query": query}
        require(len(source_search._json(full)) < source_search.MAX_RESPONSE - 256, "SEARCH_LIMIT")
        if issue:
            return source_calls._error(mcp.Failed(issue), full)
        return {"status": "ok", "result": full, "error": None}
    except source_calls._FAILURES as exc:
        return source_calls._error(exc, result)


def main(argv=None):
    parser = source_search.Parser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    sub = parser.add_subparsers(required=True, dest="action")
    common = {"repository": "stable repository ID", "commit": "full lowercase SHA-1 commit ID",
              "engine": "docker or podman", "image": "approved full local GitNexus 1.6.3 image ID",
              "bundle": "approved FTS directory", "sha256": "trusted SHA-256 of fts.json"}
    actions = {"prepare": {"repo": "standalone local checkout", "output": "new private receiver directory"},
               "check": {"repo": "prepared receiver's project directory", "generation": "approved generation_sha256",
                         "caller": "calling symbol", "caller-path": "exact caller file",
                         "callee": "called symbol", "callee-path": "exact callee file"}}
    for action, flags in actions.items():
        p = sub.add_parser(action, allow_abbrev=False, argument_default=argparse.SUPPRESS)
        for flag, help_text in {**common, **flags}.items():
            p.add_argument("--" + flag, required=True, action=source_search.Once, help=help_text)
    try:
        values = vars(parser.parse_args(argv))
        command = prepare if values.pop("action") == "prepare" else check
        reply = command(**values)
    except source_git.SourceError as exc:
        reply = source_calls._error(exc)
    print(source_search._json(reply))
    return {"ok": 0, "error": 1, "partial": 2}[reply["status"]]


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
