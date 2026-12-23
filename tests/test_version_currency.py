"""The weekly version currency report, run against recorded upstream answers. Nothing here uses the network."""

import datetime as dt
import importlib.util
import io
import json
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("version_currency", ROOT / "scripts/version_currency.py")
vc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vc)

# Upstream answers recorded on 2026-12-20, trimmed to the fields the script reads.
# The tini answer was added on 2026-12-23, from its release page.
RECORDED = json.loads((ROOT / "tests/version_currency_responses.json").read_text(encoding="utf-8"))
DAY = dt.date(2026, 12, 20)
# The pinned values on that day, so these checks do not change when a pin is bumped.
PINNED = {
    "grype": "0.124.0",
    "osv-scanner": "2.8.0",
    "gitleaks (CI)": "8.30.1",
    "tini (tools base)": "0.19.0",
    "AFL++ (QA native image)": "dbaf11913c1b2702dee5b4d3dcfffd52f1defe50",
    "Ghidra (reader)": "12.2",
    "GhidraMCP (reader)": "7.1.0",
    "Ghidra (legacy image)": "12.0.4",
    "GhidraMCP (legacy image)": "5.5.0",
    "boofuzz (QA protocol image)": "0.4.2",
    "boofuzz (legacy protocol image)": "0.4.2",
    "scapy (QA protocol image)": "2.8.0",
    "scapy (legacy protocol image)": "2.5.0",
    "mcp (Ghidra reader bridge)": "1.30.0",
    "mcp (CI checks)": "1.30.0",
    "Playwright (frontend npm lock)": "1.59.1",
    "Playwright (browser image)": "1.59.1",
    "TypeScript (frontend npm lock)": "5.9.3",
    "ESLint (frontend npm lock)": "9.39.4",
    "Node (frontend toolchain)": "22",
}


def recorded(responses=RECORDED):
    calls = []

    def fetch(url):
        calls.append(url)
        if url not in responses:
            raise vc.UpstreamError("HTTP 404")
        return json.loads(json.dumps(responses[url]))

    fetch.calls = calls
    return fetch


def make_repo(tmp_path, files, pins, holds=()):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (tmp_path / ".github").mkdir(exist_ok=True)
    (tmp_path / vc.PINS).write_text(json.dumps({"format": "spt.version-pins/1", "pins": list(pins)}),
                                    encoding="utf-8")
    (tmp_path / vc.HOLDS).write_text(json.dumps({"format": "spt.version-holds/1", "holds": list(holds)}),
                                     encoding="utf-8")
    return tmp_path


def run(tmp_path, capsys, fetch, *extra, today="2026-12-20"):
    code = vc.main(["--root", str(tmp_path), "--today", today, *extra], fetch=fetch)
    out = capsys.readouterr()
    return code, out.out, out.err


MCP_PIN = {"name": "mcp", "file": "bridge.lock", "pattern": "^mcp==(\\S+)$",
           "source": {"type": "pypi", "package": "mcp"}, "hold": "mcp-1"}
MCP_HOLD = {"id": "mcp-1", "pin": "mcp 1.x", "where": "bridge.lock", "below": "2",
            "reason": "The bridge needs mcp below 2.", "review_by": "2027-01-31"}


def test_checked_in_pins_and_holds_match_the_repository():
    holds = vc.load_holds(ROOT)
    pins = vc.load_pins(ROOT, holds)
    assert {pin["name"] for pin in pins} == set(PINNED)
    assert {pin["hold"] for pin in pins if "hold" in pin} <= set(holds)
    for hold in holds.values():
        assert (ROOT / hold["where"]).is_file()
        assert len(hold["reason"]) > 20


def test_report_on_recorded_answers():
    holds = vc.load_holds(ROOT)
    pins = [{**pin, "current": PINNED[pin["name"]]} for pin in vc.load_pins(ROOT, holds)]
    fetch = recorded()
    rows = {row["name"]: row for row in (vc.check_pin(pin, holds, fetch) for pin in pins)}
    status = {name: row["status"] for name, row in rows.items()}
    assert status == {
        "grype": vc.CURRENT,
        "osv-scanner": vc.CURRENT,
        "gitleaks (CI)": vc.CURRENT,
        "tini (tools base)": vc.CURRENT,
        "AFL++ (QA native image)": vc.CURRENT,
        "Ghidra (reader)": vc.CURRENT,
        "GhidraMCP (reader)": vc.BEHIND,
        "Ghidra (legacy image)": vc.BEHIND,
        "GhidraMCP (legacy image)": vc.BEHIND,
        "boofuzz (QA protocol image)": vc.CURRENT,
        "boofuzz (legacy protocol image)": vc.CURRENT,
        "scapy (QA protocol image)": vc.CURRENT,
        "scapy (legacy protocol image)": vc.BEHIND,
        "mcp (Ghidra reader bridge)": vc.HELD,
        "mcp (CI checks)": vc.HELD,
        "Playwright (frontend npm lock)": vc.BEHIND,
        "Playwright (browser image)": vc.BEHIND,
        "TypeScript (frontend npm lock)": vc.HELD,
        "ESLint (frontend npm lock)": vc.HELD,
        "Node (frontend toolchain)": vc.BEHIND,
    }
    assert rows["Ghidra (legacy image)"]["newest"] == "12.2"
    assert rows["mcp (CI checks)"]["newest"] == "2.4.0"
    assert "detail" not in rows["mcp (CI checks)"]
    assert rows["TypeScript (frontend npm lock)"]["detail"] == "newer versions below 6 are not checked"
    assert rows["Node (frontend toolchain)"]["newest"] == "26.15.1"
    assert rows["AFL++ (QA native image)"]["newest"] == "v5.03c (dbaf11913c1b)"
    assert all(url.startswith("https://") for url in fetch.calls)

    text, findings = vc.report(list(rows.values()), holds, DAY)
    assert findings == 7
    assert "- Node (frontend toolchain): behind" in text
    # Every row shows its notes, including the limits of rows that need no attention.
    lock = "`requirements/frontend/package-lock.json`"
    for line in (
        "| mcp (CI checks) | `.github/ci/requirements.txt` | 1.30.0 | 2.4.0 | held (`mcp-1`) | - |",
        f"| TypeScript (frontend npm lock) | {lock} | 5.9.3 | 7.1.2 | held (`typescript-5`) | "
        "newer versions below 6 are not checked |",
        f"| ESLint (frontend npm lock) | {lock} | 9.39.4 | 10.17.0 | held (`eslint-9`) | "
        "newer versions below 10 are not checked |",
        "| Node (frontend toolchain) | `images/frontend-node-toolchain/Dockerfile` | 22 | 26.15.1 | behind | "
        "newest LTS, compared by major version |",
        "| Playwright (browser image) | `.github/ci/qualify-frontend.sh` | 1.59.1 | 1.66.1 | behind | "
        "read from the comment above the image digest; update both together |",
    ):
        assert f"\n{line}\n" in text
    assert "(expired)" not in text


def test_each_source_is_fetched_once(tmp_path, capsys):
    pins = [{**MCP_PIN, "name": f"mcp {n}", "pattern": f"^mcp{n}==(\\S+)$"} for n in (1, 2)]
    make_repo(tmp_path, {"bridge.lock": "mcp1==1.30.0\nmcp2==1.30.0\n"}, pins, [MCP_HOLD])
    fetch = recorded()
    code, out, _ = run(tmp_path, capsys, fetch)
    assert code == 0
    assert fetch.calls == ["https://pypi.org/pypi/mcp/json"]
    assert out.count("| 1.30.0 | 2.4.0 | held (`mcp-1`) |") == 2


def test_pin_above_its_hold_needs_attention(tmp_path, capsys):
    make_repo(tmp_path, {"bridge.lock": "mcp==2.0.1\n"}, [MCP_PIN], [MCP_HOLD])
    code, out, _ = run(tmp_path, capsys, recorded())
    assert code == 0
    assert "- mcp: above its hold (the hold caps it below 2). Pinned 2.0.1 in `bridge.lock`." in out


@pytest.mark.parametrize("answer, status", [
    ({"version": "7.0.0-beta"}, "behind (`ts-5`) | - |"),
    ({"name": "typescript", "dist-tags": {"latest": "5.9.3"}, "versions": {}}, "current (`ts-5`) | - |"),
    ({"name": "typescript", "dist-tags": {"latest": "7.1.2"}, "versions": {}},
     "held (`ts-5`) | newer versions below 6 are not checked |"),
])
def test_npm_answers_with_a_hold(tmp_path, capsys, answer, status):
    pin = {"name": "ts", "file": "lock", "pattern": "^typescript (\\S+)$",
           "source": {"type": "npm", "package": "typescript"}, "hold": "ts-5"}
    hold = {"id": "ts-5", "pin": "TypeScript 5", "where": "lock", "below": "6",
            "reason": "Peer ranges stop at TypeScript 5.", "review_by": "2027-03-31"}
    make_repo(tmp_path, {"lock": "typescript 5.9.3\n"}, [pin], [hold])
    code, out, _ = run(tmp_path, capsys, recorded({"https://registry.npmjs.org/typescript/latest": answer}))
    assert code == 0
    newest = answer.get("version") or answer["dist-tags"]["latest"]
    assert f"\n| ts | `lock` | 5.9.3 | {newest} | {status}\n" in out


def test_hold_reports_a_newer_release_below_its_ceiling(tmp_path, capsys):
    make_repo(tmp_path, {"bridge.lock": "mcp==1.28.1\n"}, [MCP_PIN], [MCP_HOLD])
    code, out, _ = run(tmp_path, capsys, recorded())
    assert code == 0
    assert "- mcp: behind within hold (newest below 2 is 1.30.0). Pinned 1.28.1 in `bridge.lock`." in out


def test_expired_hold_needs_attention(tmp_path, capsys):
    make_repo(tmp_path, {"bridge.lock": "mcp==1.30.0\n"}, [MCP_PIN], [MCP_HOLD])
    out_file = tmp_path / "out"
    code, out, _ = run(tmp_path, capsys, recorded(), "--github-output", str(out_file), today="2027-02-01")
    assert code == 0
    assert "Hold `mcp-1` (mcp 1.x) was due for review on 2027-01-31." in out
    assert "| 2027-01-31 (expired) |" in out
    output = out_file.read_text(encoding="utf-8")
    assert output.startswith("findings=1\nreport<<EOF_")
    delimiter = output.splitlines()[1].split("<<", 1)[1]
    assert output.endswith(f"\n{delimiter}\n")
    assert output.count(delimiter) == 2


def test_hold_is_not_due_on_its_review_day(tmp_path, capsys):
    make_repo(tmp_path, {"bridge.lock": "mcp==1.30.0\n"}, [MCP_PIN], [MCP_HOLD])
    out_file = tmp_path / "out"
    code, out, _ = run(tmp_path, capsys, recorded(), "--github-output", str(out_file), today="2027-01-31")
    assert code == 0
    assert "was due for review" not in out
    assert "| 2027-01-31 |" in out and "(expired)" not in out
    assert out_file.read_text(encoding="utf-8").startswith("findings=0\n")


def test_hold_with_a_cap_keeps_a_legacy_pin_quiet(tmp_path, capsys):
    pin = {"name": "scapy", "file": "Dockerfile", "pattern": "scapy==(\\S+)",
           "source": {"type": "pypi", "package": "scapy"}, "hold": "scapy-legacy"}
    hold = {"id": "scapy-legacy", "pin": "scapy 2.5.0", "where": "Dockerfile", "below": "2.5.1",
            "reason": "The legacy image stays as it is.", "review_by": "2027-06-30"}
    make_repo(tmp_path, {"Dockerfile": "RUN pip3 install scapy==2.5.0\n"}, [pin], [hold])
    code, out, _ = run(tmp_path, capsys, recorded())
    assert code == 0
    assert "Nothing. Every tracked pin is current or held" in out
    assert "\n| scapy | `Dockerfile` | 2.5.0 | 2.8.0 | held (`scapy-legacy`) | - |\n" in out
    # Without the cap, the hold only records the reason, and the pin still needs attention.
    make_repo(tmp_path, {}, [pin], [{k: v for k, v in hold.items() if k != "below"}])
    code, out, _ = run(tmp_path, capsys, recorded())
    assert code == 0
    assert "- scapy: behind. Pinned 2.5.0 in `Dockerfile`. Upstream: 2.8.0." in out


def test_nothing_to_report(tmp_path, capsys):
    make_repo(tmp_path, {"bridge.lock": "mcp==1.30.0\n"}, [MCP_PIN], [MCP_HOLD])
    summary = tmp_path / "summary.md"
    summary.write_text("before\n", encoding="utf-8")
    code, out, _ = run(tmp_path, capsys, recorded(), "--summary", str(summary), "--github-output",
                       str(tmp_path / "out"))
    assert code == 0
    assert "Nothing. Every tracked pin is current or held" in out
    assert summary.read_text(encoding="utf-8") == "before\n" + out
    assert (tmp_path / "out").read_text(encoding="utf-8").startswith("findings=0\n")


def test_yanked_and_pre_releases_are_skipped(tmp_path, capsys):
    responses = {"https://pypi.org/pypi/demo/json": {"releases": {
        "1.0.0": [{"yanked": False}],
        "1.1.0": [{"yanked": True}, {"yanked": True}],
        "1.2.0rc1": [{"yanked": False}],
        "1.3.0": [],
    }}}
    pin = {"name": "demo", "file": "req.txt", "pattern": "^demo==(\\S+)$",
           "source": {"type": "pypi", "package": "demo"}}
    make_repo(tmp_path, {"req.txt": "demo==1.0.0\n"}, [pin])
    code, out, _ = run(tmp_path, capsys, recorded(responses))
    assert code == 0
    assert "| demo | `req.txt` | 1.0.0 | 1.0.0 | current |" in out


def test_commit_pin_behind_the_newest_release(tmp_path, capsys):
    responses = {
        "https://api.github.com/repos/o/tool/releases/latest": {"tag_name": "v5.04c", "draft": False,
                                                                "prerelease": False},
        "https://api.github.com/repos/o/tool/commits/v5.04c": {"sha": "1" * 40},
    }
    pin = {"name": "tool", "file": "Dockerfile", "pattern": "^ARG COMMIT=([0-9a-f]{40})$",
           "source": {"type": "github", "repo": "o/tool", "compare": "commit"}}
    make_repo(tmp_path, {"Dockerfile": "ARG COMMIT=" + "2" * 40 + "\n"}, [pin])
    code, out, _ = run(tmp_path, capsys, recorded(responses))
    assert code == 0
    assert "| tool | `Dockerfile` | 222222222222 | v5.04c (111111111111) | behind |" in out


@pytest.mark.parametrize("answer", [
    {"tag_name": "v1.0 <img src=x>", "draft": False, "prerelease": False},
    {"tag_name": "v1.0\n# injected", "draft": False, "prerelease": False},
    {"name": "no tag"},
    ["not", "an", "object"],
    {"tag_name": "v2.0.0-rc.1", "draft": False, "prerelease": True},
])
def test_unusable_upstream_answers_are_not_shown(tmp_path, capsys, answer):
    pins = [
        {"name": "odd", "file": "Dockerfile", "pattern": "^ARG ODD=(\\S+)$",
         "source": {"type": "github", "repo": "o/odd"}},
        {"name": "missing", "file": "Dockerfile", "pattern": "^ARG GONE=(\\S+)$",
         "source": {"type": "npm", "package": "gone"}},
        {"name": "fine", "file": "Dockerfile", "pattern": "^ARG FINE=(\\S+)$",
         "source": {"type": "npm", "package": "fine"}},
    ]
    make_repo(tmp_path, {"Dockerfile": "ARG ODD=1.0\nARG GONE=1.0\nARG FINE=2.0.0\n"}, pins)
    responses = {"https://api.github.com/repos/o/odd/releases/latest": answer,
                 "https://registry.npmjs.org/fine/latest": {"version": "2.0.0"}}
    code, out, _ = run(tmp_path, capsys, recorded(responses))
    assert code == 0
    assert "- odd: could not check (" in out
    assert "- missing: could not check (HTTP 404)." in out
    assert "| fine | `Dockerfile` | 2.0.0 | 2.0.0 | current |" in out
    assert "img" not in out and "injected" not in out and "rc.1" not in out


def test_table_cells_are_escaped(tmp_path, capsys):
    hold = {**MCP_HOLD, "reason": "Pipes | and\nnew lines stay in one cell."}
    make_repo(tmp_path, {"bridge.lock": "mcp==1.30.0\n"}, [MCP_PIN], [hold])
    _, out, _ = run(tmp_path, capsys, recorded())
    assert "| Pipes \\| and new lines stay in one cell. |" in out


@pytest.mark.parametrize("change, message", [
    ({"file": "missing.lock"}, "missing.lock does not exist"),
    ({"file": "../outside"}, "bad repository path"),
    ({"pattern": "^mcp==(\\S+)"}, "exactly once (found 2)"),
    ({"pattern": "^nothing==(.*)$"}, "found 0"),
    ({"pattern": "mcp"}, "exactly one group"),
    ({"pattern": "(mcp)==(.*)"}, "exactly one group"),
    ({"pattern": "(unclosed"}, "bad pattern"),
    ({"hold": "nope"}, "unknown hold nope"),
    ({"source": {"type": "ftp"}}, "needs a source type"),
    ({"source": {"type": "github", "repo": "../x"}}, "owner/name"),
    ({"source": {"type": ["github"]}}, "needs a source type"),
    ({"source": {"type": "github", "repo": "o/r", "compare": "comit"}}, "source.compare can only be commit"),
    ({"source": {"type": "github", "repo": "o/r", "tag": "(unclosed"}}, "bad source.tag"),
    ({"source": {"type": "github", "repo": "o/r", "tag": "^v.+$"}}, "source.tag needs exactly one group"),
    ({"source": {"type": "github", "repo": "o/r", "tag": 1}}, "bad source.tag"),
    ({"source": {"type": "pypi", "package": "mcp", "compare": "commit"}}, "a pypi source takes only"),
    ({"source": {"type": "pypi", "pakage": "mcp"}}, "a pypi source takes only"),
    ({"source": {"type": "node-lts", "package": "node"}}, "a node-lts source takes only"),
    ({"note": " "}, "empty note"),
    ({"extra": 1}, "unknown keys"),
])
def test_config_errors_stop_the_report(tmp_path, capsys, change, message):
    # The default pattern matches only the first line.
    make_repo(tmp_path, {"bridge.lock": "mcp==1.30.0\nmcp==1.30.0 again\n"}, [{**MCP_PIN, **change}],
              [MCP_HOLD])
    code, out, err = run(tmp_path, capsys, recorded())
    assert code == 2
    assert out == ""
    assert message in err


@pytest.mark.parametrize("change, message", [
    ({"review_by": "31/01/2027"}, "review_by as YYYY-MM-DD"),
    ({"below": "2.x"}, "below as a release number"),
    ({"where": "gone.lock"}, "gone.lock does not exist"),
    ({"reason": " "}, "needs a reason"),
])
def test_hold_errors_stop_the_report(tmp_path, capsys, change, message):
    make_repo(tmp_path, {"bridge.lock": "mcp==1.30.0\n"}, [MCP_PIN], [{**MCP_HOLD, **change}])
    code, _, err = run(tmp_path, capsys, recorded())
    assert code == 2
    assert message in err


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_token_goes_only_to_the_github_api(monkeypatch):
    seen = []

    def urlopen(request, timeout):
        seen.append(request)
        return Response(b'{"ok": true}')

    monkeypatch.setattr(vc.urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token-value")
    assert vc.fetch_json("https://api.github.com/repos/o/r/releases/latest") == {"ok": True}
    assert vc.fetch_json("https://pypi.org/pypi/mcp/json") == {"ok": True}
    github, pypi = seen
    # An unredirected header is not copied to a redirected request.
    assert github.unredirected_hdrs == {"Authorization": "Bearer test-token-value"}
    assert "Authorization" not in github.headers
    assert not pypi.has_header("Authorization")
    with pytest.raises(vc.UpstreamError, match="not an HTTPS URL"):
        vc.fetch_json("http://api.github.com/repos/o/r/releases/latest")


def test_fetch_errors_carry_no_upstream_text(monkeypatch):
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 403, "rate limit text", {}, io.BytesIO(b"body text"))

    monkeypatch.setattr(vc.urllib.request, "urlopen", refuse)
    with pytest.raises(vc.UpstreamError) as error:
        vc.fetch_json("https://api.github.com/repos/o/r/releases/latest")
    assert str(error.value) == "HTTP 403"
    monkeypatch.setattr(vc.urllib.request, "urlopen", lambda request, timeout: Response(b"<html>"))
    with pytest.raises(vc.UpstreamError, match="^response is not JSON$"):
        vc.fetch_json("https://pypi.org/pypi/mcp/json")
