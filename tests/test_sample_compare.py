"""Check the parts of the sample comparison that need no Docker: archive members, allowed logs and limits."""

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "sample_compare", ROOT / "examples/sample-multimodule-project/compare.py")
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)


def member(name, data, mtime=b"0", uid=b"0", gid=b"0", mode=b"644"):
    header = (name.ljust(16) + mtime.ljust(12) + uid.ljust(6) + gid.ljust(6) + mode.ljust(8)
              + str(len(data)).encode().ljust(10) + b"`\n")
    assert len(header) == 60
    return header + data + (b"\n" if len(data) % 2 else b"")


def copy_at(host):
    """A Copy without the project: only host matters to the checks below."""
    copy = object.__new__(compare.Copy)
    copy.host = host
    return copy


def write(copy, path, data):
    file = copy.host / "build" / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data)


def test_archives_compare_members_without_times_owners_and_modes(tmp_path):
    old, new, changed = (copy_at(tmp_path / name) for name in ("old", "new", "changed"))
    # An odd size makes ar pad the member, so the second header starts one byte later.
    write(old, "lib.a", b"!<arch>\n" + member(b"a.o/", b"odd") + member(b"b.o/", b"even"))
    write(new, "lib.a", b"!<arch>\n" + member(b"a.o/", b"odd", b"1700000000", b"1000", b"1000", b"100600")
          + member(b"b.o/", b"even", b"1700000001", b"23456", b"23457", b"100755"))
    write(changed, "lib.a", b"!<arch>\n" + member(b"a.o/", b"odd") + member(b"b.o/", b"evem"))
    assert old.content("lib.a") == [(b"a.o/".ljust(16), b"odd"), (b"b.o/".ljust(16), b"even")]
    assert old.content("lib.a") == new.content("lib.a")
    assert old.content("lib.a") != changed.content("lib.a")


def test_broken_archives_raise_and_other_files_are_bytes(tmp_path):
    copy = copy_at(tmp_path)
    write(copy, "plain.a", b"not an archive")
    write(copy, "short.a", b"!<arch>\n" + member(b"a.o/", b"data")[:50])
    write(copy, "other.so", b"\x7fELF")
    with pytest.raises(ValueError, match="not an ar archive"):
        copy.content("plain.a")
    with pytest.raises(ValueError, match="no member header at byte 8"):
        copy.content("short.a")
    assert copy.content("other.so") == b"\x7fELF"


@pytest.mark.parametrize(("path", "allowed"), [
    ("debug/test-results/x.log", True),
    ("release/memcheck/test_bytes.log", True),
    ("debug/bytes/.ninja_log", True),
    ("debug/bytes/CMakeFiles/CMakeConfigureLog.yaml", True),
    ("debug/bytes/Testing/Temporary/LastTest.log", True),
    ("debug/bytes/CMakeCache.txt", False),
    ("debug/test-results/nested/x.log", False),
    ("debug/test-debug/out.log", False),
    ("debug/memcheck/test_bytes.txt", False),
])
def test_only_listed_logs_may_differ(path, allowed):
    assert compare.varies(path) is allowed


def library_pair(tmp_path):
    old, new = copy_at(tmp_path / "old"), copy_at(tmp_path / "new")
    for copy in (old, new):
        for kind in compare.TYPES:
            write(copy, f"{kind}/lib64/{compare.LIBRARY}", b"library")
    return old, new


def test_contents_report_at_most_20_files(tmp_path):
    old, new = library_pair(tmp_path)
    for number in range(25):
        write(old, f"debug/bytes/{number:02}.o", b"old")
        write(new, f"debug/bytes/{number:02}.o", b"new")
    write(old, "debug/bytes/.ninja_log", b"old")
    write(new, "debug/bytes/.ninja_log", b"new")
    assert len(compare.differing(old, new)) == 25
    found = compare.same_contents(old, new)
    assert found[:2] == ["another content: debug/bytes/00.o", "another content: debug/bytes/01.o"]
    assert found[20:] == ["and 5 more"] and len(found) == 21


def test_contents_need_the_shared_library(tmp_path):
    old, new = copy_at(tmp_path / "old"), copy_at(tmp_path / "new")
    write(old, "debug/x.o", b"same")
    write(new, "debug/x.o", b"same")
    assert compare.same_contents(old, new) == ["no shared library to compare"]
    old, new = library_pair(tmp_path / "pair")
    assert compare.same_contents(old, new) == []


def test_permission_errors_name_the_error_and_the_user(capsys):
    def fail():
        raise PermissionError(13, "Permission denied", "/work/project/bytes/src/bytes.c")

    report = compare.Report()
    report.check("a check", fail)
    assert report.failed == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "FAILED a check"
    assert lines[1].strip() == f"Permission denied: /work/project/bytes/src/bytes.c (as uid {compare.os.getuid()})"
