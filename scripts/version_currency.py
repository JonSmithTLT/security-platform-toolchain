#!/usr/bin/env python3
"""Report pins that are behind upstream and version holds that are due for review.

Read-only, standard library only. Each pin's version is read from the repository file that holds it.
Most pins are read from the build input itself. A pin read from a comment, such as the Playwright browser
image, is only as current as that comment. The pins are listed in .github/version-pins.json and the
deliberate holds in .github/version-holds.json. Upstream text never reaches the report: only values that
pass a strict version or commit pattern are shown.
"""

import argparse
import datetime as dt
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = ".github/version-pins.json"
HOLDS = ".github/version-holds.json"
TITLE = "Version currency report"

VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}")
FINAL = re.compile(r"[0-9]+(?:\.[0-9]+)*")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9_.-]*/)?[A-Za-z0-9][A-Za-z0-9_.-]*")
HOLD_KEYS = {"id", "pin", "where", "reason", "review_by", "below"}
PIN_KEYS = {"name", "file", "pattern", "source", "hold", "note"}
# The keys each source type accepts.
SOURCES = {
    "github": {"type", "repo", "tag", "compare"},
    "pypi": {"type", "package"},
    "npm": {"type", "package"},
    "node-lts": {"type"},
}
MAX_BYTES = 32 * 1024 * 1024

# Statuses. Every one except CURRENT and HELD needs attention.
CURRENT = "current"
HELD = "held"
BEHIND = "behind"
BEHIND_IN_HOLD = "behind within hold"
UNCHECKED = "could not check"
AHEAD = "newer than upstream"
ABOVE_HOLD = "above its hold"


class ConfigError(Exception):
    """The pins or holds file is wrong, or a pin no longer matches its file."""


class UpstreamError(Exception):
    """An upstream answer was missing or unusable. The message never contains upstream text."""


def key(version):
    """Sort key for a final release such as 1.30.0, or None for anything else."""
    if not FINAL.fullmatch(version):
        return None
    parts = [int(part) for part in version.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def repo_file(root, relative):
    if not isinstance(relative, str) or not relative or relative.startswith("/") or "\\" in relative:
        raise ConfigError(f"bad repository path: {relative!r}")
    if ".." in Path(relative).parts:
        raise ConfigError(f"bad repository path: {relative!r}")
    path = root / relative
    if not path.is_file():
        raise ConfigError(f"{relative} does not exist")
    return path


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ConfigError(f"cannot read {path.name}: {error}") from None


def load_holds(root):
    data = load_json(root / HOLDS)
    if not isinstance(data, dict) or data.get("format") != "spt.version-holds/1":
        raise ConfigError(f"{HOLDS} needs format spt.version-holds/1")
    holds = {}
    for hold in data.get("holds", []):
        if not isinstance(hold, dict) or not {"id", "pin", "where", "reason", "review_by"} <= hold.keys():
            raise ConfigError(f"a hold in {HOLDS} lacks id, pin, where, reason or review_by")
        if set(hold) - HOLD_KEYS:
            raise ConfigError(f"hold {hold['id']} has unknown keys")
        if hold["id"] in holds:
            raise ConfigError(f"hold {hold['id']} is listed twice")
        for field in ("id", "pin", "reason"):
            if not isinstance(hold[field], str) or not hold[field].strip():
                raise ConfigError(f"hold {hold['id']} needs a {field}")
        repo_file(root, hold["where"])
        try:
            hold["review_by"] = dt.date.fromisoformat(hold["review_by"])
        except (TypeError, ValueError):
            raise ConfigError(f"hold {hold['id']} needs review_by as YYYY-MM-DD") from None
        if "below" in hold and key(str(hold["below"])) is None:
            raise ConfigError(f"hold {hold['id']} needs below as a release number")
        holds[hold["id"]] = hold
    return holds


def load_pins(root, holds):
    data = load_json(root / PINS)
    if not isinstance(data, dict) or data.get("format") != "spt.version-pins/1":
        raise ConfigError(f"{PINS} needs format spt.version-pins/1")
    pins = []
    for pin in data.get("pins", []):
        if not isinstance(pin, dict) or not {"name", "file", "pattern", "source"} <= pin.keys():
            raise ConfigError(f"a pin in {PINS} lacks name, file, pattern or source")
        name = pin["name"]
        if set(pin) - PIN_KEYS:
            raise ConfigError(f"pin {name} has unknown keys")
        source = pin["source"]
        kind = source.get("type") if isinstance(source, dict) else None
        if not isinstance(kind, str) or kind not in SOURCES:
            raise ConfigError(f"pin {name} needs a source type: {', '.join(sorted(SOURCES))}")
        if set(source) - SOURCES[kind]:
            raise ConfigError(f"pin {name}: a {kind} source takes only {', '.join(sorted(SOURCES[kind]))}")
        if kind == "github" and not REPO.fullmatch(str(source.get("repo", ""))):
            raise ConfigError(f"pin {name} needs source.repo as owner/name")
        if kind in ("pypi", "npm") and not PACKAGE.fullmatch(str(source.get("package", ""))):
            raise ConfigError(f"pin {name} needs source.package")
        if "compare" in source and source["compare"] != "commit":
            raise ConfigError(f"pin {name}: source.compare can only be commit")
        if "tag" in source:
            try:
                tag = re.compile(source["tag"])
            except (re.error, TypeError):
                raise ConfigError(f"pin {name} has a bad source.tag") from None
            if tag.groups != 1:
                raise ConfigError(f"pin {name}: source.tag needs exactly one group")
        if "note" in pin and (not isinstance(pin["note"], str) or not pin["note"].strip()):
            raise ConfigError(f"pin {name} has an empty note")
        if "hold" in pin and pin["hold"] not in holds:
            raise ConfigError(f"pin {name} names unknown hold {pin['hold']}")
        text = repo_file(root, pin["file"]).read_text(encoding="utf-8")
        try:
            pattern = re.compile(pin["pattern"], re.MULTILINE)
        except (re.error, TypeError):
            raise ConfigError(f"pin {name} has a bad pattern") from None
        if pattern.groups != 1:
            raise ConfigError(f"pin {name}: the pattern needs exactly one group")
        found = pattern.findall(text)
        if len(found) != 1:
            raise ConfigError(f"pin {name}: the pattern must match {pin['file']} exactly once "
                              f"(found {len(found)})")
        value = found[0]
        expected = COMMIT if source.get("compare") == "commit" else VERSION
        if not expected.fullmatch(value):
            raise ConfigError(f"pin {name}: {pin['file']} has an unexpected value")
        pins.append({**pin, "current": value})
    return pins


def fetch_json(url):
    """GET a JSON document over HTTPS. The token goes only to api.github.com, and never across a redirect."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise UpstreamError("not an HTTPS URL")
    request = urllib.request.Request(url, headers={"Accept": "application/json",
                                                   "User-Agent": "spt-version-currency"})
    token = os.environ.get("GITHUB_TOKEN", "")
    if parts.hostname == "api.github.com":
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        if token:
            request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as error:
        raise UpstreamError(f"HTTP {error.code}") from None
    except (urllib.error.URLError, OSError):
        raise UpstreamError("network error") from None
    if len(body) > MAX_BYTES:
        raise UpstreamError("response too large")
    try:
        return json.loads(body)
    except ValueError:
        raise UpstreamError("response is not JSON") from None


def field(data, name):
    if not isinstance(data, dict) or name not in data:
        raise UpstreamError("unexpected response")
    return data[name]


def checked(value, pattern=VERSION):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise UpstreamError("unexpected version format")
    return value


def newest(versions, below=None):
    ranked = [(key(v), v) for v in versions if key(v) is not None]
    if below is not None:
        ranked = [(k, v) for k, v in ranked if k < key(below)]
    return max(ranked)[1] if ranked else None


def upstream(source, fetch, below=None):
    """Return {"newest": version, "allowed": newest below the hold, "commit": sha} for one source."""
    kind = source["type"]
    if kind == "github":
        api = f"https://api.github.com/repos/{source['repo']}"
        release = fetch(f"{api}/releases/latest")
        if field(release, "draft") or field(release, "prerelease"):
            raise UpstreamError("latest release is a draft or prerelease")
        tag = checked(field(release, "tag_name"))
        match = re.fullmatch(source.get("tag", r"v?(.+)"), tag)
        if not match:
            raise UpstreamError("unexpected tag format")
        result = {"newest": checked(match.group(1)), "tag": tag}
        if source.get("compare") == "commit":
            commit = fetch(f"{api}/commits/{urllib.parse.quote(tag, safe='')}")
            result["commit"] = checked(field(commit, "sha"), COMMIT)
        return result
    if kind == "pypi":
        data = fetch(f"https://pypi.org/pypi/{source['package']}/json")
        releases = field(data, "releases")
        if not isinstance(releases, dict):
            raise UpstreamError("unexpected response")
        # A release counts if it has files and not all of them are yanked.
        usable = [v for v, files in releases.items()
                  if isinstance(files, list) and files
                  and not all(isinstance(f, dict) and f.get("yanked") for f in files)]
        top = newest(usable)
        if top is None:
            raise UpstreamError("no final release")
        result = {"newest": checked(top)}
        if below is not None:
            allowed = newest(usable, below)
            result["allowed"] = checked(allowed) if allowed else None
        return result
    if kind == "npm":
        data = fetch(f"https://registry.npmjs.org/{source['package']}/latest")
        # Some registry mirrors answer with the whole package document instead of the latest version.
        if isinstance(data, dict) and "version" not in data and isinstance(data.get("dist-tags"), dict):
            return {"newest": checked(data["dist-tags"].get("latest"))}
        return {"newest": checked(field(data, "version"))}
    if kind == "node-lts":
        data = fetch("https://nodejs.org/dist/index.json")
        if not isinstance(data, list):
            raise UpstreamError("unexpected response")
        lts = [e["version"][1:] for e in data
               if isinstance(e, dict) and e.get("lts") and str(e.get("version", "")).startswith("v")]
        top = newest(lts)
        if top is None:
            raise UpstreamError("no LTS release")
        return {"newest": checked(top), "major": True}
    raise UpstreamError("unknown source")


def compare(current, latest, major=False):
    a, b = key(current), key(latest)
    if a is None or b is None:
        return CURRENT if current == latest else BEHIND
    if major:
        a, b = a[:1], b[:1]
    if a == b:
        return CURRENT
    return BEHIND if a < b else AHEAD


def judge(current, found, below):
    """Decide the status of one pin from its upstream answer and its hold's cap, if any."""
    if "commit" in found:
        return {"current": current[:12], "newest": f"{found['tag']} ({found['commit'][:12]})",
                "status": CURRENT if found["commit"] == current else BEHIND}
    result = {"newest": found["newest"]}
    if found.get("major"):
        result["detail"] = "newest LTS, compared by major version"
    status = compare(current, found["newest"], found.get("major", False))
    if below is not None:
        cap, now, top = key(below), key(current), key(found["newest"])
        if now is not None and now >= cap:
            status = ABOVE_HOLD
            result["detail"] = f"the hold caps it below {below}"
        elif status == BEHIND and top is not None and top >= cap:
            status = HELD
            if "allowed" not in found:
                result["detail"] = f"newer versions below {below} are not checked"
            elif found["allowed"] is not None and compare(current, found["allowed"]) == BEHIND:
                status = BEHIND_IN_HOLD
                result["detail"] = f"newest below {below} is {found['allowed']}"
    result["status"] = status
    return result


def check_pin(pin, holds, fetch):
    hold = holds.get(pin.get("hold"))
    below = str(hold["below"]) if hold and "below" in hold else None
    row = {"name": pin["name"], "file": pin["file"], "current": pin["current"], "hold": pin.get("hold"),
           "note": pin.get("note")}
    try:
        return {**row, **judge(pin["current"], upstream(pin["source"], fetch, below), below)}
    except UpstreamError as error:
        return {**row, "status": UNCHECKED, "detail": str(error), "newest": None}
    except Exception:  # A malformed answer must not stop the other checks.
        return {**row, "status": UNCHECKED, "detail": "unexpected response", "newest": None}


def cell(text):
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def report(rows, holds, today):
    expired = [h for h in holds.values() if h["review_by"] < today]
    attention = [r for r in rows if r["status"] not in (CURRENT, HELD)]
    lines = [f"# {TITLE}", "",
             f"Checked on {today.isoformat()}: {len(rows)} pins and {len(holds)} holds. "
             f"The pins are listed in `{PINS}` and the holds in `{HOLDS}`.", ""]
    lines += ["## Needs attention", ""]
    if not attention and not expired:
        lines += ["Nothing. Every tracked pin is current or held, and no hold is past its review date.", ""]
    for row in attention:
        detail = f" ({row['detail']})" if row.get("detail") else ""
        newest = f" Upstream: {cell(row['newest'])}." if row.get("newest") else ""
        lines.append(f"- {cell(row['name'])}: {row['status']}{cell(detail)}. "
                     f"Pinned {cell(row['current'])} in `{cell(row['file'])}`.{newest}")
    for hold in expired:
        lines.append(f"- Hold `{cell(hold['id'])}` ({cell(hold['pin'])}) was due for review on "
                     f"{hold['review_by'].isoformat()}. Renew it with a reason, or lift it.")
    if attention or expired:
        lines.append("")
    lines += ["## Pins", "", "| Pin | File | Pinned | Newest upstream | Status | Notes |",
              "|---|---|---|---|---|---|"]
    for row in rows:
        status = row["status"] + (f" (`{row['hold']}`)" if row.get("hold") else "")
        notes = "; ".join(text for text in (row.get("detail"), row.get("note")) if text) or "-"
        lines.append(f"| {cell(row['name'])} | `{cell(row['file'])}` | {cell(row['current'])} | "
                     f"{cell(row.get('newest') or '-')} | {cell(status)} | {cell(notes)} |")
    lines += ["", "## Holds", "", "| Hold | Pin | Where | Review by | Reason |", "|---|---|---|---|---|"]
    for hold in holds.values():
        due = hold["review_by"].isoformat() + (" (expired)" if hold["review_by"] < today else "")
        lines.append(f"| `{cell(hold['id'])}` | {cell(hold['pin'])} | `{cell(hold['where'])}` | {due} | "
                     f"{cell(hold['reason'])} |")
    return "\n".join(lines) + "\n", len(attention) + len(expired)


def main(argv=None, fetch=fetch_json, today=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: this checkout)")
    parser.add_argument("--today", type=dt.date.fromisoformat, help="date for hold reviews, YYYY-MM-DD")
    parser.add_argument("--summary", type=Path, help="append the Markdown report to this file")
    parser.add_argument("--github-output", type=Path, help="append findings= and report= for a later job")
    args = parser.parse_args(argv)
    today = args.today or today or dt.date.today()
    try:
        holds = load_holds(args.root)
        pins = load_pins(args.root, holds)
    except ConfigError as error:
        print(f"version_currency: {error}", file=sys.stderr)
        return 2
    answers = {}

    def once(url):
        """Fetch each URL once per run, failures included, since several pins share a source."""
        if url not in answers:
            try:
                answers[url] = (True, fetch(url))
            except UpstreamError as error:
                answers[url] = (False, error)
        ok, answer = answers[url]
        if not ok:
            raise answer
        return json.loads(json.dumps(answer))

    rows = [check_pin(pin, holds, once) for pin in pins]
    text, findings = report(rows, holds, today)
    sys.stdout.write(text)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(text)
    if args.github_output:
        delimiter = f"EOF_{secrets.token_hex(16)}"
        with args.github_output.open("a", encoding="utf-8") as out:
            out.write(f"findings={findings}\nreport<<{delimiter}\n{text}{delimiter}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
