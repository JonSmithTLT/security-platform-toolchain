"""What the four scans say about things that they could not read."""

import io
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))
sys.path.insert(0, str(Path(__file__).parents[1] / "images" / "scanners"))
import not_scanned  # noqa: E402
from tests.containers import mixed_image  # noqa: E402


@pytest.mark.parametrize("written, name", [
    ("plain.zip", "plain.zip"),
    (r'"a\x7f.gz"', "a\x7f.gz"),
    (r'"\u00e9 \"q\"\\\n\U0001f600"', 'é "q"\\\n😀'),
    (r'"\xff.zip"', "�.zip"),
])
def test_names_in_the_log_of_gitleaks_are_read_as_go_writes_them(written, name):
    assert not_scanned.quoted(written) == name


def test_an_image_with_plain_and_compressed_layers_is_read_by_its_other_form(tmp_path):
    files, place = mixed_image.image(), tmp_path / "i.tar"
    place.write_bytes(mixed_image.packed(files))
    assert not_scanned.image(f"docker-archive:{place}") == f"oci-archive:{place}"
    for other in (str(place), "registry.example/one:1", f"docker-archive:{tmp_path}/none.tar"):
        assert not_scanned.image(other) == other
    # All of one kind, without the other form, and damaged: as the person said it.
    layers = json.loads(files["manifest.json"])
    layers[0]["Layers"].pop()
    for changed in ({**files, "manifest.json": json.dumps(layers).encode()}, {name: data for name, data in files.items() if name != "index.json"}, {**files, "manifest.json": b"[1]"}):
        place.write_bytes(mixed_image.packed(changed))
        assert not_scanned.image(f"docker-archive:{place}") == f"docker-archive:{place}"


def test_the_gaps_fit_a_command_line(tmp_path):
    rows = tmp_path / "rows"
    for code in not_scanned.MESSAGES:
        not_scanned.add(rows, [not_scanned.row(code, f"{code}{number}" + "\N{GRINNING FACE}" * 400, "x") for number in range(30)])
    gaps = not_scanned.report(rows, tmp_path / "list")
    assert len(json.dumps(gaps)) < 100_000 and all(gap["count"] == 30 and gap["at"] for gap in gaps)
    assert len((tmp_path / "list").read_text().splitlines()) == 30 * len(not_scanned.MESSAGES)


def test_what_a_tool_quotes_from_a_file_is_not_repeated(tmp_path):
    log, report = tmp_path / "log", tmp_path / "report"
    log.write_text('Error running go/gomod extractor: workspace/go.mod: could not extract: unknown directive: planted-value\n')
    (row,) = not_scanned.osv(log, "/workspace")
    assert row["path"] == "go.mod" and "planted" not in json.dumps(row)
    log.write_text("")
    report.write_text(json.dumps({"files": [{"location": {"path": "/yarn.lock"}, "unknowns": ["yarn: bad line planted-value"]}]}))
    (row,) = not_scanned.syft(log, report, "/workspace")
    assert row["path"] == "yarn.lock" and "planted" not in json.dumps(row)


def unopened(tmp_path, names, artifacts=(), rows=(), target="/w", kind="RegularFile"):
    for name, data in (("files", {"files": [{"location": {"path": name}, "metadata": {"type": kind}} for name in names]}), ("packages", {"artifacts": artifacts})):
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "rows").write_text("".join(json.dumps({"path": path}) + "\n" for path in rows), encoding="utf-8")
    return [row["path"] for row in not_scanned.unopened(tmp_path / "files", tmp_path / "packages", target, tmp_path / "rows")]


def test_an_archive_that_syft_does_not_open_is_named(tmp_path):
    named = ["a.whl", "b/a.tar", "a.tar.gz", "A.TGZ", "a.tar.zst", "a.zip", "a.7z", "a.gem", "a.egg", "a.nupkg", "a.crate", "a.pex", "a.aar", "x!y.tar.xz"]
    others = ["a.jar", "a.war", "a.rpm", "a.deb", "page.1.gz", "a.tar.gz.sig", "a.tar.md", "tar", "zip", "a.whl/x.py", "main.c"]
    assert unopened(tmp_path, [f"/{name}" for name in named + others]) == named
    assert unopened(tmp_path, ["/a.whl"], kind="SymbolicLink") == []


def packed(files):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return raw.getvalue()


def test_what_syft_passes_over_in_an_archive_is_named(tmp_path):
    good = packed({"META-INF/MANIFEST.MF": "x", "deep/broken.jar": b"PK no", "web/tool.whl": b"PK"})
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.zip").write_bytes(packed({"good.jar": good, "broken.jar": b"PK\3\4 cut", "more.tar.gz": b"x", "disk.iso": b"x", "read.me": b"x"}))
    (tree / "fat.war").write_bytes(packed({"WEB-INF/lib/a.jar": good[:-30]}))
    (tree / "alone.jar").write_bytes(b"cut")      # Syft names this one by itself.
    (tree / "disk.iso").write_bytes(b"x")
    for target in (str(tree), f"dir:{tree}"):
        found = unopened(tmp_path, ["/app.zip", "/fat.war", "/alone.jar", "/disk.iso"], target=target)
        assert sorted(found) == ["app.zip", "app.zip!broken.jar", "app.zip!disk.iso", "app.zip!good.jar!deep/broken.jar", "app.zip!good.jar!web/tool.whl", "app.zip!more.tar.gz",
                                 "disk.iso", "fat.war!WEB-INF/lib/a.jar"]


@pytest.mark.parametrize("name", ["one.zip", "one.tar.gz"])
def test_the_paths_of_a_single_archive_are_those_in_it(tmp_path, name):
    """Syft opens it as if it were a folder."""
    files = {"lib/good.jar": packed({"a": "x"}), "lib/fat.jar": packed({"in/bad.jar": b"cut", "x.whl": b"x"}), "tool.whl": b"x"}
    if name.endswith("zip"):
        (tmp_path / name).write_bytes(packed(files))
    else:
        with tarfile.open(tmp_path / name, "w:gz") as archive:
            for path, data in files.items():
                member = tarfile.TarInfo(f"./{path}")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    assert unopened(tmp_path, [f"/{path}" for path in files], target=str(tmp_path / name)) == ["tool.whl", "lib/fat.jar!in/bad.jar", "lib/fat.jar!x.whl"]


def test_what_syft_opens_elsewhere_and_not_in_an_archive_is_named(tmp_path):
    (tmp_path / "a.zip").write_bytes(packed({"UP.JAR": b"x", "a.rpm": b"x", "a.deb": b"x", "read.me": b"x"}))
    assert unopened(tmp_path, ["/a.zip", "/M.JAR", "/a.rpm"], target=str(tmp_path)) == ["a.zip", "M.JAR", "a.zip!UP.JAR", "a.zip!a.rpm", "a.zip!a.deb"]


def test_an_archive_that_is_accounted_for_is_not_named(tmp_path):
    artifacts = [{"type": "java-archive", "locations": [{"path": "/jars.zip"}]},  # Syft looks for nothing else in a .zip.
                 {"type": "rpm", "metadata": {"files": [{"path": "/usr/share/pip.whl"}]}},
                 {"type": "deb", "metadata": {"files": None}}, {"type": "rpm", "metadata": None}]
    assert unopened(tmp_path, ["/jars.zip", "/usr/share/pip.whl", "/cut.zip", "/other.whl"], artifacts, ["cut.zip"]) == ["jars.zip", "other.whl"]


def test_what_no_scan_opens_hides_nothing_and_is_named_once(tmp_path):
    rows = [not_scanned.row("NOT_OPENED", "a.jar", "x"), not_scanned.row("NOT_OPENED", "a.jar", "x", "1234567"), not_scanned.row("NOT_OPENED", "b.jar", "x"),
            not_scanned.row("NOT_READABLE", "b.jar", "y"), not_scanned.row("NOT_OPENED", "c.jar", "x", "1234567")]
    not_scanned.add(tmp_path / "rows", rows)
    assert [(gap["code"], gap["at"]) for gap in not_scanned.report(tmp_path / "rows", tmp_path / "list")] == [
        ("NOT_READABLE", ["b.jar"]), ("NOT_OPENED", ["a.jar", "c.jar (commit 1234567)"])]


def test_a_single_file_as_the_target_has_its_own_name(tmp_path):
    for name in ("a.whl", "a.tar.gz", "i.tar"):
        (tmp_path / name).touch()
    assert unopened(tmp_path, [""], target=f"file:{tmp_path}/a.whl") == unopened(tmp_path, [], target=f"{tmp_path}/a.whl") == ["a.whl"]
    assert unopened(tmp_path, ["", "/in/package.json"], target=f"file:{tmp_path}/a.tar.gz") == []  # Syft opened this one.
    assert unopened(tmp_path, [], target=f"docker-archive:{tmp_path}/i.tar") == []  # an image without a file


def test_a_file_of_another_user_is_not_called_damaged(tmp_path):
    (tmp_path / "log").write_text("Error running javascript/packagelockjson extractor: w/package-lock.json: Open(package-lock.json): open x: permission denied\n")
    assert [row["code"] for row in not_scanned.osv(tmp_path / "log", "/w")] == ["NOT_READABLE"]


@pytest.fixture
def listed(tmp_path, monkeypatch):
    """The user's list of what to leave out."""
    def write(*lines):
        (tmp_path / "list").write_text("\n".join(lines), encoding="utf-8")
        monkeypatch.setenv("SPT_EXCLUDES", str(tmp_path / "list"))
        not_scanned.excludes.cache_clear()
    yield write
    monkeypatch.undo()
    not_scanned.excludes.cache_clear()


@pytest.mark.parametrize("line, left_out, scanned", [
    ("lib/a.zip", ["lib/a.zip"], ["lib/a.zipx", "x/lib/a.zip", "lib/aXzip", "lib"]),
    ("./lib/", ["lib", "lib/x/y"], ["libs", "a/lib"]),
    ("lib/**", ["lib", "lib/x"], ["libs"]),
    ("*.pdb", ["a.pdb", "a.pdb/x"], ["x/a.pdb", ".pdbx"]),
    ("**/*.pdb", ["a.pdb", "x/y/a.pdb"], ["a.pdb2"]),
    ("a/**/b", ["a/b", "a/x/y/b", "a/b/c"], ["a/xb", "ab"]),
    ("v?/[x]+(1).c", ["v1/[x]+(1).c"], ["v12/[x]+(1).c", "v1/x.c"]),
    ("**", ["a", "a/b"], []),
])
def test_a_line_of_the_list_names_these_paths(listed, monkeypatch, line, left_out, scanned):
    listed("# a comment", "", f"  {line}  ")
    for scanner in ("gitleaks", "syft", "osv"):
        monkeypatch.setenv("SPT_EXCLUDES_FOR", scanner)
        form = re.compile(not_scanned.regex(not_scanned.excludes()[3]))
        for skip in (not_scanned.left_out, form.match):
            assert all(map(skip, left_out)) and not any(map(skip, scanned))
    assert not_scanned.topmost(left_out[-1])[1] == 3


def test_a_name_with_a_star_is_about_files_and_not_about_those_in_an_archive(listed, monkeypatch):
    monkeypatch.setenv("SPT_EXCLUDES_FOR", "gitleaks")
    listed("*.pem", "app.zip")
    skip = not_scanned.left_out
    assert not skip("other.zip!key.pem") and skip("app.zip!key.txt") and skip("a.pem")


def test_the_other_scanners_know_no_files_in_archives(listed, monkeypatch):
    monkeypatch.setenv("SPT_EXCLUDES_FOR", "syft")
    listed("conf")
    assert not_scanned.left_out("conf/a") and not not_scanned.left_out("conf!d/a")


def test_a_list_with_many_stars_takes_no_time(listed):
    listed("*a" * 40 + "b")
    assert not not_scanned.left_out("a" * 200) and not_scanned.left_out("a" * 200 + "b")


def test_a_list_that_is_not_utf_8_is_refused(listed, tmp_path):
    listed()
    (tmp_path / "list").write_bytes(b"d\xff\n")
    not_scanned.excludes.cache_clear()
    with pytest.raises(ValueError, match="is not a text in UTF-8"):
        not_scanned.excludes()


def test_only_what_is_named_as_left_out_takes_a_gap_away(listed, tmp_path):
    listed("old")
    rows = tmp_path / "rows"
    not_scanned.add(rows, [not_scanned.row("LEFT_OUT", "old", "asked")] + [not_scanned.row("FILE_NOT_READ", path, "bad") for path in ("old/a", "older", "new/old")])
    assert {item["code"]: item["at"] for item in not_scanned.report(rows, tmp_path / "file")} == {"LEFT_OUT": ["old"], "FILE_NOT_READ": ["new/old", "older"]}


def test_osv_scanner_names_several_broken_files_of_one_kind_in_lines_of_their_own(tmp_path):
    log = tmp_path / "log"
    log.write_text("Error running a/b extractor: \n\tw/x/go.mod: could not extract: bad\n\tw/go.mod: could not extract: bad\nError running c/d extractor: w/y.lock: could not extract: bad\nend\n")
    assert [(item["code"], item["path"]) for item in not_scanned.osv(log, "/w")] == [("PACKAGES_NOT_READ", path) for path in ("x/go.mod", "go.mod", "y.lock")]


@pytest.mark.parametrize("line", ["/lib", "../lib", "lib/../x", "lib//x", ".", "!lib", "a\\b", "a**/b", "a\x07", "d\ufffd"])
def test_a_line_that_is_no_path_is_refused(listed, line):
    listed("fine", line)
    with pytest.raises(ValueError, match="Line 2 of .*Write a path from the top"):
        not_scanned.excludes()


def test_a_lockfile_that_is_left_out_goes_out_of_the_result(listed, tmp_path, capsys):
    listed("old/yarn.lock")
    report, log = tmp_path / "report", tmp_path / "log"
    kept = {"source": {"path": "/w/yarn.lock"}, "packages": [{"groups": [{}, {}]}, {}]}
    report.write_text(json.dumps({"results": [kept, {"source": {"path": "/w/old/yarn.lock"}, "packages": [{"groups": [{}]}]}]}))
    log.write_text("Scanned /w/yarn.lock file and found 5 packages\nScanned /w/old/yarn.lock file and found 7 packages\nother\n")
    not_scanned.lockfiles("/w", report, log)
    assert json.loads(report.read_text())["results"] == [kept] and capsys.readouterr().out == "1 2\n"
    assert log.read_text() == "Scanned /w/yarn.lock file and found 5 packages\nother\n"


def test_only_packages_with_a_version_and_a_known_kind_were_compared(listed, tmp_path):
    listed("old/yarn.lock")
    good = {"name": "a", "version": "1", "ecosystem": "npm", "purl": "pkg:npm/a@1"}
    local = {"name": "b", "version": "0.0.0", "ecosystem": "Go", "purl": "pkg:golang/b@0.0.0?replace_path=.%2Fb"}
    packages = [{"package": package} for package in (good, {**good, "version": ""}, {**good, "ecosystem": ""}, local)]
    (tmp_path / "report").write_text(json.dumps({"results": [{"source": {"path": f"/w/{name}"}, "packages": packages} for name in ("yarn.lock", "old/yarn.lock")]}))
    assert not_scanned.compared("/w", tmp_path / "report") == 1


def test_only_the_secret_scan_can_go_on_with_nothing_but_the_history(listed, monkeypatch, tmp_path):
    (tmp_path / "w/.git").mkdir(parents=True)
    (tmp_path / "w/.git/HEAD").write_text("x")
    (tmp_path / "w/a").write_text("x")
    listed("a")
    for scanner, goes_on in (("gitleaks", True), ("syft", False), ("osv", False)):
        monkeypatch.setenv("SPT_EXCLUDES_FOR", scanner)
        assert not_scanned.excluded(str(tmp_path / "w"), tmp_path / "rows") is goes_on
