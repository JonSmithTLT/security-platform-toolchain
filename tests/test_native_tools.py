"""Unit tests for commands/native_tools.py and P6 native_ci subcommands."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import native_ci, native_tools


SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"


def _validate(schema_name: str, data: dict) -> None:
    schema = json.loads((SCHEMAS / f"{schema_name}.schema.json").read_text(encoding="utf-8"))
    Draft7Validator(schema).validate(data)


def test_parse_gcov_text_hits_misses_and_nonexec():
    sample = "\n".join([
        "        -:    0:Source:/tmp/src/sum.c",
        "        -:    0:Graph:sum.gcno",
        "        1:    1:int sum(int left, int right) {",
        "        1:    2:    if (left < 0) {",
        "    #####:    3:        return right - left;",
        "        -:    4:    }",
        "        1*:   5:    return left + right;",
        "    =====:    6:    return 0;",
        "        -:    7:}",
    ])
    src, lines = native_tools.parse_gcov_text(sample)
    assert src == "/tmp/src/sum.c"
    assert lines == {1: 1, 2: 1, 3: 0, 5: 1, 6: 0}


def test_collect_gcov_coverage_missing_gcda_errors(tmp_path):
    log = io.StringIO()
    with pytest.raises(native_tools.CoverageMissingError, match="no .gcda"):
        native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", log)


def test_collect_gcov_coverage_aggregates_and_writes_lcov(tmp_path, monkeypatch):
    source_root = tmp_path / "src"
    source_root.mkdir()
    (source_root / "sum.c").write_text("int sum(int a,int b){return a+b;}\n", encoding="utf-8")
    build_root = source_root / "build"
    build_root.mkdir()
    (build_root / "sum.gcda").write_bytes(b"fake")
    raw_dir = tmp_path / "raw"

    def fake_run(cmd, cwd, **kwargs):
        assert cmd[0] == "gcov"
        gcov_out = Path(cwd) / "sum.c.gcov"
        gcov_out.write_text(
            f"        -:    0:Source:{source_root / 'sum.c'}\n"
            "        2:    1:int sum(int a, int b) {\n"
            "    #####:    2:    return b - a;\n"
            "        2:    3:    return a + b;\n",
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary = native_tools.collect_gcov_coverage(build_root, source_root, raw_dir, io.StringIO())
    assert summary == {
        "gcda_count": 1,
        "lines_hit": 2,
        "lines_missed": 1,
        "lines_total": 3,
        "line_rate": round(2 / 3, 4),
        "files": 1,
    }
    cov_doc = json.loads((raw_dir / "coverage.json").read_text(encoding="utf-8"))
    assert cov_doc["files"][0]["path"] == "sum.c"
    assert cov_doc["files"][0]["hit_lines"] == [1, 3]
    assert cov_doc["files"][0]["missed_lines"] == [2]
    lcov = (raw_dir / "coverage.info").read_text(encoding="utf-8")
    assert "SF:sum.c" in lcov and "DA:1,2" in lcov and "DA:2,0" in lcov and "LH:2" in lcov and "LF:3" in lcov


def test_parse_cppcheck_xml_normalizes_findings(tmp_path):
    xml_file = tmp_path / "cppcheck.xml"
    src_root = tmp_path / "src"
    src_root.mkdir()
    src_file = src_root / "main.c"
    src_file.write_text("int main(){}\n", encoding="utf-8")
    xml_file.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<results version="2"><errors>'
        f'<error id="nullPointer" severity="error" msg="Possible null deref">'
        f'<location file="{src_file}" line="10" column="4"/></error>'
        f'<error id="unusedVariable" severity="style" msg="Unused variable x"/>'
        f'</errors></results>',
        encoding="utf-8",
    )
    findings = native_tools.parse_cppcheck_xml(xml_file, src_root)
    assert len(findings) == 2
    assert findings[0]["severity"] == "high"
    assert findings[0]["location"] == {"file": "main.c", "line_start": 10, "col_start": 4}
    assert findings[1]["severity"] == "info"
    _validate("tool-result", {"schema_version": "1.0.0", "tool": "native-ci", "findings": findings})


def test_run_source_analysis_incomplete_and_partial(tmp_path, monkeypatch):
    src_root = tmp_path / "src"
    src_root.mkdir()
    (src_root / "a.c").write_text("int a(void){return 0;}\n", encoding="utf-8")
    raw_dir = tmp_path / "raw"

    def fake_run(cmd, **kwargs):
        if cmd[0] == "cppcheck":
            out_arg = next(a for a in cmd if a.startswith("--output-file="))
            Path(out_arg.split("=", 1)[1]).write_text(
                '<?xml version="1.0"?><results version="2"><errors/></results>',
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="")

    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    with pytest.raises(native_tools.AnalysisIncompleteError):
        native_tools.run_source_analysis(src_root, None, raw_dir, io.StringIO(), require_compile_commands=True)
    summary = json.loads((raw_dir / "analysis-summary.json").read_text(encoding="utf-8"))
    assert summary["completeness"] == "incomplete"

    summary, findings = native_tools.run_source_analysis(
        src_root, None, raw_dir, io.StringIO(), require_compile_commands=False,
    )
    assert summary["completeness"] == "partial"
    assert summary["clang_tidy"] == "skipped_missing_compile_commands"
    assert findings == []


def test_run_source_analysis_runs_clang_tidy_and_skips_build_dir(tmp_path, monkeypatch):
    src_root = tmp_path / "src"
    (src_root / "build").mkdir(parents=True)
    (src_root / "app.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (src_root / "build/generated.c").write_text("int g(void){return 0;}\n", encoding="utf-8")
    (src_root / "build/compile_commands.json").write_text("[]", encoding="utf-8")
    seen_tidy = []

    def fake_run(cmd, **kwargs):
        if cmd[0] == "cppcheck":
            assert "--file-list=-" in cmd
            assert b"app.c" in kwargs["input"]
            assert b"generated.c" not in kwargs["input"]
            out_arg = next(a for a in cmd if a.startswith("--output-file="))
            Path(out_arg.split("=", 1)[1]).write_text(
                '<?xml version="1.0"?><results version="2"><errors/></results>',
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0)
        if cmd[0] == "clang-tidy":
            seen_tidy.extend(cmd)
            kwargs["stdout"].write("app.c:1:5: warning: sample [bugprone-foo]\napp.c:2:1: fatal error: missing.h\n")
            return subprocess.CompletedProcess(cmd, 0)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary, _ = native_tools.run_source_analysis(
        src_root, src_root / "build", tmp_path / "raw", io.StringIO(),
        exclude_dirs=(src_root / "build",),
    )
    assert summary["completeness"] == "complete"
    assert summary["clang_tidy"] == "ran"
    assert summary["clang_tidy_diagnostics"] == 2
    assert summary["sources_scanned"] == 1
    assert summary["sources_truncated"] is False
    assert any(a.endswith("app.c") for a in seen_tidy)
    assert not any("generated.c" in a for a in seen_tidy)


def test_run_source_analysis_rejects_bad_checks_and_nonzero_exits(tmp_path, monkeypatch):
    src_root = tmp_path / "src"
    src_root.mkdir()
    (src_root / "a.c").write_text("int a(void){return 0;}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid --checks"):
        native_tools.run_source_analysis(src_root, None, tmp_path / "raw", io.StringIO(), checks="bad value!")

    monkeypatch.setattr(native_tools.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2))
    with pytest.raises(ValueError, match="cppcheck failed"):
        native_tools.run_source_analysis(src_root, None, tmp_path / "raw2", io.StringIO(), require_compile_commands=False)


def test_collect_gcov_coverage_isolates_shared_headers_and_fails_on_error(tmp_path, monkeypatch):
    source_root = tmp_path / "src"
    source_root.mkdir()
    (source_root / "common.h").write_text("static inline int f(int x){return x?1:0;}\n", encoding="utf-8")
    build_root = source_root / "build"
    build_root.mkdir()
    (build_root / "a.gcda").write_bytes(b"a")
    (build_root / "b.gcda").write_bytes(b"b")
    cwds = []

    def fake_run(cmd, cwd, **kwargs):
        cwds.append(Path(cwd))
        hits = "1" if "a.gcda" in cmd[-1] else "0"
        c_line = f"        {hits}:    1:line1\n" if hits == "1" else "    #####:    1:line1\n"
        (Path(cwd) / "common.h.gcov").write_text(
            f"        -:    0:Source:{source_root / 'common.h'}\n" + c_line,
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary = native_tools.collect_gcov_coverage(build_root, source_root, tmp_path / "raw", io.StringIO())
    assert len(set(cwds)) == 2
    assert summary["lines_hit"] == 1 and summary["lines_missed"] == 0

    monkeypatch.setattr(native_tools.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1))
    with pytest.raises(native_tools.CoverageMissingError, match="gcov failed"):
        native_tools.collect_gcov_coverage(build_root, source_root, tmp_path / "raw2", io.StringIO())


def test_package_fixture_deterministic_and_smoke(tmp_path):
    templates = tmp_path / "templates"
    unit = templates / "unit-derived"
    unit.mkdir(parents=True)
    (unit / "build.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "cat > \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\" <<'SH'\n"
        "#!/usr/bin/env bash\n"
        "[ -z \"${ASAN_OPTIONS:-}${UBSAN_OPTIONS:-}\" ] || exit 9\n"
        "echo spt-unit-fixture:ok\n"
        "SH\n"
        "chmod 0755 \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\"\n",
        encoding="utf-8",
    )
    (unit / "harness.c").write_text("/* placeholder */\n", encoding="utf-8")

    raw_dir = tmp_path / "raw"
    norm_dir = tmp_path / "normalized"
    log_path = tmp_path / "fixture.log"
    with log_path.open("w", encoding="utf-8") as log_handle:
        result = native_tools.package_fixture(
            "unit-derived", "my_fixture", raw_dir, norm_dir, log_handle,
            smoke=True, templates_dir=templates,
        )
    assert result["status"] == "smoked"
    assert result["engine"] == "unit"
    manifest = json.loads((norm_dir / "harness-manifest.json").read_text(encoding="utf-8"))
    _validate("harness-manifest", manifest)
    assert manifest["binary_sha256"] == result["binary_sha256"]
    assert manifest["sanitizers"] == [] and result["sanitizers"] == []

    pkg = raw_dir / "harness-package.tar.gz"
    first_sha = hashlib.sha256(pkg.read_bytes()).hexdigest()
    with tarfile.open(pkg, "r:gz") as tar:
        names = tar.getnames()
        assert "harness-manifest.json" in names
        assert "build/my_fixture" in names
        for member in tar.getmembers():
            assert member.mtime == 0 and member.uid == 0 and member.gid == 0
        bin_info = tar.getmember("build/my_fixture")
        assert bin_info.mode == 0o755
        binary_bytes = tar.extractfile(bin_info).read()
        assert hashlib.sha256(binary_bytes).hexdigest() == result["binary_sha256"]

    raw_dir2 = tmp_path / "raw2"
    norm_dir2 = tmp_path / "normalized2"
    with (tmp_path / "fixture2.log").open("w", encoding="utf-8") as log_handle2:
        native_tools.package_fixture(
            "unit-derived", "my_fixture", raw_dir2, norm_dir2, log_handle2,
            smoke=True, templates_dir=templates,
        )
    assert hashlib.sha256((raw_dir2 / "harness-package.tar.gz").read_bytes()).hexdigest() == first_sha


def test_package_fixture_sanitized_template_records_sanitizers_and_skips_leak_check(tmp_path):
    templates = tmp_path / "templates"
    sanitized = templates / "unit-sanitized"
    sanitized.mkdir(parents=True)
    # The fake fixture fails its smoke unless LeakSanitizer is switched off, as under --cap-drop=ALL.
    (sanitized / "build.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "cat > \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\" <<'SH'\n"
        "#!/usr/bin/env bash\n"
        "case \"${ASAN_OPTIONS:-}\" in *detect_leaks=0*) ;; *) exit 9;; esac\n"
        "case \"${UBSAN_OPTIONS:-}\" in *halt_on_error=1*) echo spt-unit-sanitized:ok;; *) exit 8;; esac\n"
        "SH\n"
        "chmod 0755 \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\"\n",
        encoding="utf-8",
    )
    (sanitized / "harness.c").write_text("/* placeholder */\n", encoding="utf-8")
    with (tmp_path / "fixture.log").open("w", encoding="utf-8") as log_handle:
        result = native_tools.package_fixture(
            "unit-sanitized", "san_fixture", tmp_path / "raw", tmp_path / "norm", log_handle,
            smoke=True, templates_dir=templates,
        )
    assert result["status"] == "smoked" and result["engine"] == "unit"
    assert result["sanitizers"] == ["address", "undefined"]
    manifest = json.loads((tmp_path / "norm" / "harness-manifest.json").read_text(encoding="utf-8"))
    _validate("harness-manifest", manifest)
    assert manifest["sanitizers"] == ["address", "undefined"]
    with tarfile.open(tmp_path / "raw" / "harness-package.tar.gz", "r:gz") as tar:
        packed = json.loads(tar.extractfile("harness-manifest.json").read())
    assert packed == manifest


def test_unit_sanitized_template_ships_only_in_the_rocky8_image():
    root = SCHEMAS.parent
    template = root / "images/c-cpp-analysis/templates-rocky8/unit-sanitized"
    build = (template / "build.sh").read_text(encoding="utf-8")
    assert "-fsanitize=address,undefined" in build and "sanitize-recover" not in build
    assert "-Werror" in build and (template / "harness.c").is_file()
    assert not (root / "images/harness-builder/templates/unit-sanitized").exists()
    rocky8 = (root / "images/c-cpp-analysis/Dockerfile.rocky8").read_text(encoding="utf-8")
    assert "COPY images/c-cpp-analysis/templates-rocky8/ /opt/spt/harness-templates/" in rocky8
    for legacy in (root / "images").glob("*/Dockerfile"):
        assert "templates-rocky8" not in legacy.read_text(encoding="utf-8")
    assert native_tools.TEMPLATE_SANITIZERS.keys() <= native_tools.SUPPORTED_ROCKY8_TEMPLATES


@pytest.mark.parametrize("bad_name", ["file.txt", "smoke.log", "../evil"])
def test_package_fixture_rejects_reserved_or_bad_names(tmp_path, bad_name):
    templates = tmp_path / "templates"
    unit = templates / "unit-derived"
    unit.mkdir(parents=True)
    (unit / "build.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    with pytest.raises(ValueError):
        native_tools.package_fixture(
            "unit-derived", bad_name, tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), templates_dir=templates,
        )


def test_package_fixture_rejects_unsupported_template(tmp_path):
    templates = tmp_path / "templates"
    afl = templates / "afl-c"
    afl.mkdir(parents=True)
    (afl / "build.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported template"):
        native_tools.package_fixture(
            "afl-c", "ok_name", tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), templates_dir=templates,
        )


@pytest.mark.parametrize("bad_template", ["../escape", "sub/dir", ".hidden", "missing"])
def test_package_fixture_rejects_bad_templates(tmp_path, bad_template):
    templates = tmp_path / "templates"
    templates.mkdir()
    with pytest.raises(ValueError):
        native_tools.package_fixture(
            bad_template, "ok_name", tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), templates_dir=templates,
        )


def test_package_fixture_rejects_symlink_workspace_source(tmp_path):
    templates = tmp_path / "templates"
    unit = templates / "unit-derived"
    unit.mkdir(parents=True)
    (unit / "build.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    outside = tmp_path / "secret.c"
    outside.write_text("int main(){}\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "harness.c").symlink_to(outside)
    with pytest.raises(ValueError, match="regular"):
        native_tools.package_fixture(
            "unit-derived", "ok_name", tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), from_workspace=True, workspace=ws, templates_dir=templates,
        )


def test_native_ci_parse_args_subcommands_and_legacy(monkeypatch):
    monkeypatch.setenv("JOB_ID", "p6-test")
    legacy = native_ci.parse_args(["debug", "--expect-tests", "2"])
    assert legacy.mode == "preset" and legacy.preset == "debug"
    assert legacy.with_coverage is False and legacy.with_analysis is False

    cov = native_ci.parse_args(["coverage", "--with-coverage", "--with-analysis"])
    assert cov.mode == "preset" and cov.with_coverage is True and cov.with_analysis is True

    ana = native_ci.parse_args(["analyze-source", "--allow-missing-compile-commands"])
    assert ana.mode == "analyze-source" and ana.allow_missing_compile_commands is True

    col = native_ci.parse_args(["collect-coverage", "--coverage-root", "build/cov"])
    assert col.mode == "collect-coverage" and col.coverage_root == Path("build/cov")

    fix = native_ci.parse_args(["package-fixture", "--template", "unit-derived", "--name", "f1", "--smoke"])
    assert fix.mode == "package-fixture" and fix.template == "unit-derived" and fix.smoke is True
