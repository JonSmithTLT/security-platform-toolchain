"""Check a proposed direct call at one Git commit, optionally against a pinned graph."""

import argparse
import asyncio
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from commands import source_git, source_search, source_graph
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver


def _literal(repo, repository, commit, query, path):
    answer = source_search.search_source(repo, commit, query, repository=repository, path=path)
    if answer["error"]:
        raise source_git.SourceError(answer["error"]["code"])
    return answer["result"]


def _endpoint(repo, repository, commit, name, path):
    source_git.check(isinstance(name, str) and re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,127}", name)
                     and isinstance(path, str), "INVALID_REQUEST")
    result = _literal(repo, repository, commit, name, path)
    source_git.check(result["records"] and result["records"][0]["path"] == path, "CHECK_SYMBOL_FILE")
    return result


def _snapshot(folder, repository, commit, profile):
    project = folder / "project"
    receiver.owner(project)
    receiver.owner(project / ".gitnexus")
    mcp.require(not any((project / ".gitnexus").iterdir()), "CHECK_GRAPH_LAYOUT")
    mcp.require(not receiver.git(project, "replace", "-l")
                and all(row.startswith("H ") for row in receiver.git(project, "ls-files", "-v").splitlines()),
                "CHECK_GIT_FLAGS")
    state = receiver.snapshot(folder, commit, profile, repository)
    mcp.require(isinstance(state["indexed_at"], str) and state["indexed_at"], "STALE_REGISTRY")
    # A restored generation can have separate qualification evidence.
    build = folder / "build"
    if build.exists() or build.is_symlink():
        receiver.owner(build)
        receiver.check_analysis(build / "job-report.json")
        state["report_sha256"] = receiver.digest(build / "job-report.json")
    material = {"format": "spt.source-generation/1", "repository": repository, **state}
    raw = json.dumps(material, sort_keys=True, allow_nan=False).encode()
    return {**material, "generation_sha256": hashlib.sha256(raw).hexdigest()}


def _identify(repo, repository, commit, engine, image):
    source_search._request(repo, repository, commit, "x", None, 1)
    source_git.check(engine in ("docker", "podman") and isinstance(image, str)
                     and re.fullmatch("(sha256:)?[0-9a-f]{64}", image), "INVALID_REQUEST")
    mcp.require(os.getuid() != 0, "USE_NON_ROOT")
    project = source_git._object_store(repo).parent.parent
    mcp.require(project.name == "project" and ":" not in str(project), "CHECK_GRAPH_LAYOUT")
    profile = receiver.profile_for(engine, image)
    mcp.require(profile["image"] == image.removeprefix("sha256:"), "WRONG_PROFILE")
    # The image probe can attest the runtime, not the original indexing flags.
    for field in ("analyze_args", "extensions"):
        profile.pop(field, None)
    return project.parent, _snapshot(project.parent, repository, commit, profile)


def _approved(repo, repository, commit, engine, image, generation):
    folder, before = _identify(repo, repository, commit, engine, image)
    mcp.require(before["generation_sha256"] == generation, "UNAPPROVED_GENERATION")
    return folder, before


def _edge(folder, before, literals):
    profile = before["profile"]
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="spt-call-") as scratch:
        with receiver.invocation(folder, profile, "check", without_source=True, scratch=Path(scratch)) as (cmd, log):
            evidence = asyncio.run(mcp.inspect_graph(cmd, (before, literals), log, reader=source_graph.read))
    mcp.require(before == _snapshot(folder, before["repository"], before["commit"], profile), "STATE_CHANGED")
    return source_graph.cite(folder / "project", before, literals, evidence)


def _error(exc, result=None):
    if isinstance(exc, (mcp.Failed, source_git.SourceError)):
        code = str(exc)
    elif isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        code = "TIMEOUT"
    elif isinstance(exc, (OSError, subprocess.SubprocessError)):
        code = "CHECK_ENGINE_GIT_AND_PATHS"
    else:
        code = "CHECK_PROVIDER_OUTPUT"
    return {"status": "partial" if result else "error", "result": result, "error": {"code": code}}


_FAILURES = (mcp.Failed, OSError, subprocess.SubprocessError, ValueError, KeyError, AttributeError,
             TypeError, IndexError, OverflowError, RecursionError)


def identify(*, repo, repository, commit, engine, image):
    """Describe the observed generation. The operator decides whether to approve it."""
    try:
        _, candidate = _identify(repo, repository, commit, engine, image)
        source_git.check(len(source_search._json(candidate)) < source_search.MAX_RESPONSE - 256, "SEARCH_LIMIT")
        return {"status": "ok", "result": candidate, "error": None}
    except _FAILURES as exc:
        return _error(exc)


def inspect_pair(*, repo, repository, commit, caller, caller_path, callee, callee_path,
                 tests=None, engine=None, image=None, generation=None):
    """Retain independent Git evidence if the requested graph cannot support the call."""
    result = None
    try:
        graph = any(value is not None for value in (engine, image, generation))
        source_git.check(not graph or (isinstance(generation, str) and re.fullmatch("[0-9a-f]{64}", generation)
                                       and engine is not None and image is not None), "INVALID_REQUEST")
        source_git.check(caller != callee, "INVALID_REQUEST")
        args = repo, repository, commit
        source = dict(caller=_endpoint(*args, caller, caller_path),
                      callee=_endpoint(*args, callee, callee_path),
                      references=_literal(*args, callee, caller_path),
                      tests=_literal(*args, caller, tests) if tests is not None else None, graph=None)
        source_git.check(len(source_search._json(source)) < source_search.MAX_RESPONSE - 256, "SEARCH_LIMIT")
        result = source
        if graph:
            folder, before = _approved(*args, engine, image, generation)
            full = {**source, "graph": _edge(folder, before, source)}
            source_git.check(len(source_search._json(full)) < source_search.MAX_RESPONSE - 256, "SEARCH_LIMIT")
            result = full
        return {"status": "ok", "result": result, "error": None}
    except _FAILURES as exc:
        return _error(exc, result)


def main(argv=None):
    parser = source_search.Parser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    sub = parser.add_subparsers(required=True, dest="action")
    common = {"repo": "trusted standalone checkout root", "repository": "stable repository ID",
              "commit": "full lowercase Git commit ID", "engine": "docker or podman",
              "image": "verified full local image ID for GitNexus 1.6.3"}
    pair = {"caller": "calling symbol", "caller-path": "exact caller file", "callee": "called symbol",
            "callee-path": "exact callee file", "tests": "relative file or directory to search for the caller",
            "generation": "approved generation_sha256 from identify, required with --engine and --image"}
    actions = {"identify": "fingerprint a clean project, index, registry and local image",
               "inspect": "read Git evidence, optionally checking the approved saved graph"}
    for action, description in actions.items():
        p = sub.add_parser(action, allow_abbrev=False, argument_default=argparse.SUPPRESS, help=description)
        options = common if action == "identify" else {**common, **pair}
        for flag, help_text in options.items():
            required = action == "identify" or flag not in ("engine", "image", "tests", "generation")
            p.add_argument("--" + flag, required=required, action=source_search.Once, help=help_text)
    try:
        values = vars(parser.parse_args(argv))
        command = identify if values.pop("action") == "identify" else inspect_pair
        reply = command(**values)
    except source_git.SourceError as exc:
        reply = _error(exc)
    print(source_search._json(reply))
    return {"ok": 0, "error": 1, "partial": 2}[reply["status"]]


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
