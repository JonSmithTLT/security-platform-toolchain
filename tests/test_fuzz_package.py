"""Tests for commands/fuzz_package.py, for --package of qa-native and for the AFL++ wrapper of the build image."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import fuzz_cores  # noqa: E402
import fuzz_package  # noqa: E402
import qa_native  # noqa: E402
import qa_tools  # noqa: E402

pytestmark = pytest.mark.skipif(not (shutil.which("gcc") and shutil.which("ldd")), reason="needs gcc and ldd")
WRAPPER = ROOT / "images/native-rocky8/afl-gcc-fast.sh"
RECIPES = ("images/native-rocky8/Dockerfile", "images/qa-native/Dockerfile")
# afl-fuzz sets __AFL_SHM_ID, and what afl-gcc-fast links in reads it. The text is all that a package looks for.
AFL_MARK = 'const char *mark = "__AFL_SHM_ID"; const char *shown(void) { return mark; }\n'


def gcc(folder, *arguments):
    subprocess.run(["gcc", *arguments], cwd=folder, check=True)


@pytest.fixture
def build(tmp_path):
    """A program that crashes on "BOOM", through a shared library that only its build tree has."""
    folder = tmp_path / "build"
    folder.mkdir()
    (folder / "parse.c").write_text(
        "#include <stdlib.h>\n#include <string.h>\nint parse(const char *text) "
        "{ if (!strncmp(text, \"BOOM\", 4)) abort(); return 7; }\n")
    (folder / "main.c").write_text(
        "#include <stdio.h>\nint parse(const char *text);\nint main(int count, char **args) {\n"
        "    char text[64] = {0};\n    FILE *file = fopen(args[count - 1], \"r\");\n    if (!file) return 3;\n"
        "    fread(text, 1, 63, file);\n    printf(\"parsed %d\\n\", parse(text));\n    return 0;\n}\n")
    (folder / "mark.c").write_text(AFL_MARK)
    gcc(folder, "-shared", "-fPIC", "-Wl,-soname,libparse.so.1", "parse.c", "-o", "libparse.so.1")
    gcc(folder, "-g", "-O1", "-DSECRET=/home/me", "main.c", "mark.c", "libparse.so.1",
        "-o", "target")
    return folder


@pytest.fixture
def packed(build, tmp_path, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    folder = tmp_path / "package"
    assert fuzz_package.main(["--target", str(build / "target"), "--output", str(folder)]) == 0
    monkeypatch.delenv("LD_LIBRARY_PATH")
    return folder


def refused(folder):
    with pytest.raises(fuzz_package.PackageError) as error:
        fuzz_package.verify(folder)
    return error.value.code, str(error.value)


def edit(folder, change):
    file = folder / fuzz_package.MANIFEST
    manifest = json.loads(file.read_text())
    change(manifest)
    file.write_text(json.dumps(manifest))


def test_a_package_holds_the_program_its_libraries_and_what_they_say_about_the_build(packed, build):
    manifest = json.loads((packed / fuzz_package.MANIFEST).read_text())
    assert manifest["target"] == "bin/target"
    assert manifest["instrumentation"] == "afl"
    assert {"-O1", "-g"} <= set(manifest["flags"])
    assert not any("SECRET" in flag or "/" in flag for flag in manifest["flags"])
    assert any("GCC" in text for text in manifest["compilers"])
    paths = [entry["path"] for entry in manifest["files"]]
    assert "bin/target" in paths and "lib/libparse.so.1" in paths
    # glibc has to match the loader, so it stays with the image that runs the target.
    assert not any("libc.so" in path or "ld-linux" in path for path in paths)

    # The package works after a move and without the build tree.
    moved = packed.with_name("moved here")
    packed.rename(moved)
    shutil.rmtree(build)
    package = fuzz_package.verify(moved)
    assert package.target == moved / "bin/target"
    assert package.manifest_sha256 == fuzz_package.sha256(moved / fuzz_package.MANIFEST)


@pytest.mark.parametrize("change,problem", [
    (lambda folder: (folder / "bin/target").open("ab").write(b"x"), "bin/target changed"),
    (lambda folder: (folder / "lib/libparse.so.1").open("ab").write(b"x"), "lib/libparse.so.1 changed"),
    (lambda folder: (folder / "lib/libparse.so.1").unlink(), "lib/libparse.so.1 is missing"),
    (lambda folder: (folder / "lib/libz.so.1").write_bytes(b"x"), "lib/libz.so.1 was added"),
    (lambda folder: (folder / "lib/link").symlink_to("/etc/passwd"), "lib/link in the package is not a regular file"),
])
def test_a_changed_package_is_refused(packed, change, problem):
    change(packed)
    code, message = refused(packed)
    assert code == "PACKAGE_CHANGED" and problem in message


@pytest.mark.parametrize("change", [
    lambda manifest: manifest.update(format="spt.fuzz-package/2"),
    lambda manifest: manifest.update(target="lib/libparse.so.1"),
    lambda manifest: manifest.update(target="bin/other"),
    lambda manifest: manifest.pop("files"),
    lambda manifest: manifest.pop("sanitizers"),
    lambda manifest: manifest.update(flags="-O1"),
    lambda manifest: manifest["files"][0].update(path="../bin/target"),
    lambda manifest: manifest["files"][0].update(path="/bin/target"),
    lambda manifest: manifest["files"][0].update(path="bin/.."),
    lambda manifest: manifest["files"][0].update(sha256=None),
    lambda manifest: manifest["files"].append(manifest["files"][0]),
    lambda manifest: manifest["files"].append("bin/target"),
])
def test_a_wrong_manifest_is_refused(packed, change):
    edit(packed, change)
    assert refused(packed)[0] == "PACKAGE_INVALID"


def test_no_package_a_lost_mode_and_a_path_the_loader_cannot_use_are_refused(packed, tmp_path):
    assert refused(tmp_path)[0] == "PACKAGE_MISSING"
    link = tmp_path / "link"
    link.symlink_to(packed)
    assert refused(link)[0] == "PACKAGE_MISSING"
    colon = packed.with_name("a:b")
    packed.rename(colon)
    assert refused(colon)[0] == "PACKAGE_PATH"
    (colon / "bin/target").chmod(0o644)
    assert refused(colon)[0] == "TARGET_NOT_EXECUTABLE"


def create(target, output, *more):
    with pytest.raises(fuzz_package.PackageError) as error:
        fuzz_package.create(target, output, list(more))
    assert not output.exists() and not list(output.parent.glob(f".{output.name}-*"))
    return error.value.code


def test_what_cannot_be_packed(build, tmp_path, monkeypatch):
    output = tmp_path / "package"
    assert create(build / "none", output) == "TARGET_MISSING"
    assert create(build / "main.c", output) == "TARGET_NOT_EXECUTABLE"
    script = build / "run.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    assert create(script, output) == "NOT_A_PROGRAM"
    assert create(build / "target", output) == "LIBRARY_MISSING"
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    # Another library of the same name as one that the program loads.
    (build / "other").mkdir()
    gcc(build, "-shared", "-fPIC", "mark.c", "-o", "other/libparse.so.1")
    assert create(build / "target", output, build / "other/libparse.so.1") == "LIBRARY_CONFLICT"
    # Linked by its path, because it has no soname.
    gcc(build, "-shared", "-fPIC", "parse.c", "-o", "plain.so")
    gcc(build, "main.c", str(build / "plain.so"), "-o", "by-path")
    assert create(build / "by-path", output) == "LIBRARY_BY_PATH"
    output.mkdir()
    with pytest.raises(fuzz_package.PackageError) as error:
        fuzz_package.create(build / "target", output, [])
    assert error.value.code == "OUTPUT_EXISTS"


def test_a_run_path_of_the_old_form_gives_way_to_the_package(build, tmp_path, monkeypatch):
    """CMake writes one for each shared library of a project, and for those of a company, and GCC 8 takes the form that wins over LD_LIBRARY_PATH."""
    monkeypatch.delenv("LD_LIBRARY_PATH", raising=False)
    old = f"-Wl,--disable-new-dtags,-rpath,{build}"
    gcc(build, "-shared", "-fPIC", "-Wl,-soname,libmark.so.1", "mark.c", "-o", "libmark.so.1")
    gcc(build, "-shared", "-fPIC", "-Wl,-soname,libboth.so.1", "-Wl,--no-as-needed", "parse.c", "libmark.so.1", old, "-o", "libboth.so.1")
    gcc(build, "main.c", "libboth.so.1", old, "-o", "rpath")
    built = (build / "rpath").read_bytes()
    manifest = fuzz_package.create(build / "rpath", tmp_path / "package", [])
    assert {"lib/libboth.so.1", "lib/libmark.so.1"} <= {entry["path"] for entry in manifest["files"]}
    package = fuzz_package.verify(tmp_path / "package")
    found = fuzz_package.loaded_libraries(package.target, str(package.library_dir))
    assert {name: Path(found[name]).parent for name in ("libboth.so.1", "libmark.so.1")} == {"libboth.so.1": package.library_dir, "libmark.so.1": package.library_dir}
    assert (build / "rpath").read_bytes() == built and package.target.stat().st_size == len(built), "the build itself changed"


def test_a_library_that_is_opened_later_can_be_added(build, tmp_path, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    gcc(build, "-shared", "-fPIC", "mark.c", "-o", "plugin.so")
    manifest = fuzz_package.create(build / "target", tmp_path / "package", [build / "plugin.so"])
    assert "lib/plugin.so" in [entry["path"] for entry in manifest["files"]]


def test_a_library_that_is_cut_off_is_packed_as_it_is(build, tmp_path, monkeypatch):
    """A program says itself what it can't open later. The package has what was asked for."""
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    gcc(build, "-shared", "-fPIC", "mark.c", "-o", "plugin.so")
    whole, sizes = (build / "plugin.so").read_bytes(), (0, 3, 40, 100, 4000)
    for size in sizes:
        (build / f"cut{size}.so").write_bytes(whole[:size])
    manifest = fuzz_package.create(build / "target", tmp_path / "package", [build / f"cut{size}.so" for size in sizes])
    assert {entry["path"]: entry["size_bytes"] for entry in manifest["files"]}.items() >= {f"lib/cut{size}.so": size for size in sizes}.items()
    assert fuzz_package.verify(tmp_path / "package")


def test_a_program_without_debug_information_names_no_flags(build):
    gcc(build, "main.c", "libparse.so.1", "-s", "-o", "bare")
    said = fuzz_package.describe(build / "bare")
    assert said["flags"] == [] and said["afl_plugins"] == [] and said["instrumentation"] == "none"


# What GCC's plugin leaves in a program: AFL++'s map, and a store to a variable of the thread in each block.
AFL_BLOCKS = ("__thread unsigned before; extern unsigned char *__afl_area_ptr; unsigned char *__afl_area_ptr;\n"
              "int seen(int n) { __afl_area_ptr = 0; before = 0x4711; return n; }\n")


@pytest.mark.parametrize("where, stripped, seen", [(None, False, False), (None, True, False), ("program", True, True), ("library", False, True)])
def test_a_program_that_only_the_link_made_ready_is_named(build, tmp_path, monkeypatch, capsys, where, stripped, seen):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    (build / "blocks.c").write_text(AFL_BLOCKS)
    if where == "library":
        gcc(build, "-shared", "-fPIC", "-ftls-model=initial-exec", "-Wl,-soname,libparse.so.1", "parse.c", "blocks.c", "-o", "libparse.so.1")
    gcc(build, "-O1", *(["-s"] if stripped else ["-g"]), "main.c", "mark.c", *(["blocks.c"] if where == "program" else []), "libparse.so.1", "-o", "app")
    assert fuzz_package.main(["--target", str(build / "app"), "--output", str(tmp_path / "package")]) == 0
    said = capsys.readouterr()
    assert ("the fuzzer can see about 1 blocks of code in the program" in said.out) is seen
    assert ("WARNING: the fuzzer can see almost no code in the program" in said.err and "/usr/bin/gcc" in said.err) is not seen
    assert "instrumentation afl" in said.out  # it can still be fuzzed, blindly


def test_bytes_that_only_look_like_the_plugins_do_not_count(build, tmp_path):
    """A large program from another compiler has some, in its code, its tables and its debug information."""
    source = 'const char table[] = "\\x64\\xc7\\x04\\x25";\n__asm__(".text\\n.fill {blocks}, 8, 0x2504c764\\n.fill {size}, 1, 0x90\\n.data\\n");\n'
    seen = {}
    for name, blocks, size in (("large", 3, 1_000_000), ("small", 3, 1_000), ("good", 3_000, 1_000_000), ("table", 0, 10)):
        (build / f"{name}.c").write_text(AFL_MARK + source.format(blocks=blocks, size=size))
        gcc(build, "-shared", "-fPIC", f"{name}.c", "-o", f"{name}.so")
        seen[name] = fuzz_package.gcc_block_count([build / f"{name}.so"])
    assert seen == {"large": 0, "small": 3, "good": 3_000, "table": 0}
    assert not fuzz_package.has_afl_driver([build / "good.so", tmp_path / "missing"])
    (build / "good.so").write_bytes((build / "good.so").read_bytes() + b"You can also use AFL_FUZZER_LOOPCOUNT to set N")
    assert fuzz_package.has_afl_driver([build / "small.so", build / "good.so"])


def test_nothing_is_said_of_a_program_from_clang_or_one_that_is_not_for_afl(build, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    (build / "clang.c").write_text(AFL_MARK + '__asm__(".ident \\"clang version 22.0.0\\"");\n')
    for name, source in (("other", "clang.c"), ("normal", "parse.c")):
        gcc(build, "main.c", source, "libparse.so.1", "-o", name)
        assert fuzz_package.main(["--target", str(build / name), "--output", str(tmp_path / name)]) == 0
        said = capsys.readouterr()
        assert "can see" not in said.out + said.err


def job(monkeypatch, output, *arguments):
    output.mkdir()
    monkeypatch.setenv("JOB_ID", "package-test")
    code = qa_native.main([*map(str, arguments), "--artifacts-dir", str(output)])
    return code, jobs.report(output / "job-report.json")


def test_replay_and_triage_run_the_packaged_target_with_its_libraries(packed, build, tmp_path, monkeypatch):
    shutil.rmtree(build)
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "bad").write_text("BOOM")
    (cases / "good").write_text("fine")
    code, report = job(monkeypatch, tmp_path / "replay", "replay", "--package", packed, "--cases", cases)
    assert (code, report["replay"]["not_reproduced_count"], report["replay"]["reproduced_count"]) == (1, 1, 1)
    assert report["package"]["manifest_sha256"] == fuzz_package.sha256(packed / fuzz_package.MANIFEST)
    assert "parsed 7" in (tmp_path / "replay/results/replay-runner/raw/case-0002.stdout.log").read_text()

    log = tmp_path / "crash.log"
    log.write_text("==1==ERROR: AddressSanitizer: ABRT on unknown address\n    #0 0x1 in parse parse.c:3\n")
    _, report = job(monkeypatch, tmp_path / "triage", "triage-log", "--log", log, "--package", packed,
                    "--input", cases / "bad")
    assert report["triage"]["reproduction"]["status"] == "reproduced"
    if qa_tools.find_gdb():
        assert "parse" in " ".join(report["triage"]["debugger"]["frames"])


def test_a_changed_package_never_runs(packed, tmp_path, monkeypatch):
    with (packed / "lib/libparse.so.1").open("ab") as stream:
        stream.write(b"x")
    monkeypatch.setattr(qa_tools, "run_fuzz_native", lambda *_a, **_k: pytest.fail("the target ran"))
    monkeypatch.setattr(qa_tools, "replay_cases", lambda *_a, **_k: pytest.fail("the target ran"))
    for number, command in enumerate((["fuzz", "--cores", "1", "--engine", "afl", "--allow-default-seed"], ["replay", "--cases", packed])):
        code, report = job(monkeypatch, tmp_path / str(number), *command, "--package", packed)
        assert (code, report["error_code"]) == (1, "PACKAGE_CHANGED")
        assert "lib/libparse.so.1 changed" in report["message"]


def test_fuzz_needs_the_right_instrumentation_and_afl_release(packed, tmp_path, monkeypatch):
    commit = tmp_path / "commit.txt"
    commit.write_text("b" * 40 + "\n")
    monkeypatch.setattr(fuzz_package, "AFL_COMMIT", commit)
    fuzz = ["fuzz", "--allow-default-seed", "--package", packed, "--engine"]
    code, report = job(monkeypatch, tmp_path / "1", *fuzz, "afl")
    assert (code, report["error_code"]) == (1, "PACKAGE_AFL_MISMATCH") and "b" * 40 in report["message"]
    code, report = job(monkeypatch, tmp_path / "2", *fuzz, "libfuzzer")
    assert (code, report["error_code"]) == (1, "PACKAGE_NOT_INSTRUMENTED")
    code, report = job(monkeypatch, tmp_path / "3", *fuzz, "honggfuzz")
    assert (code, report["error_code"]) == (2, "ENGINE_DEFERRED")
    code, report = job(monkeypatch, tmp_path / "4", *fuzz, "afl", "--target", packed / "bin/target")
    assert code == 1


def test_afl_gets_the_libraries_for_the_target_alone(packed, tmp_path, monkeypatch):
    seen = {}

    def engine(workers, **_kwargs):
        (worker,) = workers
        cmd = worker.command
        seen.update(cmd=cmd, env=worker.env)
        worker.log.write_text("Entering queue cycle 1\n")
        out = Path(cmd[cmd.index("-o") + 1]) / "default"
        (out / "queue").mkdir(parents=True)
        (out / "fuzzer_stats").write_text("execs_done : 5\n")
        worker.exit_code = 0
        return True, False

    monkeypatch.setattr(fuzz_cores, "run", engine)
    which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, **more: "/afl-fuzz" if name == "afl-fuzz" else which(name, **more))
    state = tmp_path / "state"
    state.mkdir()
    fuzz = ["fuzz", "--cores", "1", "--engine", "afl", "--allow-default-seed", "--package", packed, "--timeout", "1", "--state-dir", state]
    code, report = job(monkeypatch, tmp_path / "first", *fuzz)
    assert code == 0, report
    assert seen["cmd"][-2:] == [str(packed / "bin/target"), "@@"]
    assert seen["env"]["AFL_TARGET_ENV"] == f'LD_LIBRARY_PATH="{packed}/lib"' and "LD_LIBRARY_PATH" not in seen["env"]
    campaign = json.loads((tmp_path / "first/results/fuzzing/normalized/fuzz-campaign.json").read_text())
    Draft7Validator(json.loads((ROOT / "schemas/fuzz-campaign.schema.json").read_text())).validate(campaign)
    assert campaign["package"] == report["package"] and "GCC" in campaign["compiler"]
    assert campaign["target_libraries"]["libparse.so.1"] == fuzz_package.sha256(packed / "lib/libparse.so.1")


def repack(build, output, *more):
    """Pack the target again. A program that no build step changed stays byte-identical."""
    fuzz_package.create(build / "target", output, list(more))
    return output


def test_a_package_is_checked_without_loading_its_libraries_into_a_shell(build, tmp_path, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    # bash needs libtinfo, and with this one it does not start.
    gcc(build, "-shared", "-fPIC", "mark.c", "-Wl,-soname,libtinfo.so.6", "-o", "libtinfo.so.6")
    package = repack(build, tmp_path / "package", build / "libtinfo.so.6")
    monkeypatch.delenv("LD_LIBRARY_PATH")
    assert fuzz_package.verify(package).target == package / "bin/target"


def test_a_static_program_needs_no_libraries_and_libnsl_is_packed(tmp_path):
    (tmp_path / "start.s").write_text(".globl _start\n_start: mov $60, %eax\n syscall\n")
    gcc(tmp_path, "-nostdlib", "-static", "start.s", "-o", "static")
    assert fuzz_package.loaded_libraries(tmp_path / "static") == {}
    assert fuzz_package.is_glibc("libc.so.6") and fuzz_package.is_glibc("/lib64/ld-linux-x86-64.so.2")
    # Rocky has these in packages of their own.
    assert not fuzz_package.is_glibc("libnsl.so.1") and not fuzz_package.is_glibc("libnsl.so.2")


def test_a_resume_notices_a_changed_library_that_the_program_opens_later(build, tmp_path, monkeypatch):
    def engine(workers, **_kwargs):
        (worker,) = workers
        cmd = worker.command
        worker.log.write_text("Entering queue cycle 1\n")
        out = Path(cmd[cmd.index("-o") + 1]) / "default"
        (out / "queue").mkdir(parents=True, exist_ok=True)
        (out / "queue/id:000000").write_text("A")
        (out / "fuzzer_stats").write_text("execs_done : 5\n")
        worker.exit_code = 0
        return True, False

    monkeypatch.setattr(fuzz_cores, "run", engine)
    which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, **more: "/afl-fuzz" if name == "afl-fuzz" else which(name, **more))
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    gcc(build, "-shared", "-fPIC", "mark.c", "-o", "plugin.so")
    first = repack(build, tmp_path / "one", build / "plugin.so")
    gcc(build, "-shared", "-fPIC", "-DOTHER", "-O2", "-g", "mark.c", "parse.c", "-o", "plugin.so")
    second = repack(build, tmp_path / "two", build / "plugin.so")
    monkeypatch.delenv("LD_LIBRARY_PATH")
    assert fuzz_package.sha256(first / "bin/target") == fuzz_package.sha256(second / "bin/target")

    state = tmp_path / "state"
    state.mkdir()
    fuzz = ["fuzz", "--cores", "1", "--engine", "afl", "--timeout", "1", "--state-dir", state, "--package"]
    code, report = job(monkeypatch, tmp_path / "start", *fuzz, first, "--allow-default-seed")
    assert code == 0, report
    code, report = job(monkeypatch, tmp_path / "same", *fuzz, first, "--resume")
    assert code == 0, report
    code, report = job(monkeypatch, tmp_path / "other", *fuzz, second, "--resume")
    assert (code, report["error_code"]) == (1, "RESUME_MISMATCH") and "plugin.so changed" in report["message"]


def test_triage_notices_that_only_a_library_differs_from_the_campaign(build, tmp_path, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    # Named like a part of glibc, and still a file of the package.
    gcc(build, "-shared", "-fPIC", "mark.c", "-o", "libnss_own.so.2")
    packed = repack(build, tmp_path / "with-nss", build / "libnss_own.so.2")
    monkeypatch.delenv("LD_LIBRARY_PATH")
    libraries = {"libc.so.6": "of another image", **qa_tools.package_libraries(packed / "lib")}
    campaign = tmp_path / "campaign"
    campaign.mkdir()
    (campaign / "crashes.json").write_text(json.dumps({"crashes": []}))
    log = tmp_path / "crash.log"
    log.write_text("==1==ERROR: AddressSanitizer: ABRT on unknown address\n    #0 0x1 in parse parse.c:3\n")

    def match(name, recorded):
        (campaign / "fuzz-campaign.json").write_text(json.dumps(
            {"target_sha256": fuzz_package.sha256(packed / "bin/target"), "target_libraries": recorded}))
        _, report = job(monkeypatch, tmp_path / name, "triage-log", "--log", log, "--package", packed,
                        "--campaign", campaign)
        triage = report["triage"]
        return triage["identity"]["campaign"]["target_match"], " ".join(triage["limitations"])

    assert match("same", libraries)[0] == "match"
    state, limits = match("fixed", {**libraries, "libparse.so.1": "0" * 64})
    assert state == "mismatch" and "libparse.so.1 changed" in limits
    assert match("unknown", None)[0] == "unknown"


def test_both_recipes_pin_the_same_afl():
    pins = [re.findall(r"^ARG (AFLPP_\w+)=(\S+)$", (ROOT / recipe).read_text(), re.MULTILINE) for recipe in RECIPES]
    assert pins[0] == pins[1] and [name for name, _ in pins[0]] == ["AFLPP_COMMIT", "AFLPP_SHA256"]


def wrapper(tmp_path, version, *arguments):
    """Run the wrapper from PATH with a gcc of the given version, and with its last step replaced by echo."""
    fake = tmp_path / "gcc"
    fake.write_text(f"#!/bin/sh\necho {version}\n")
    fake.chmod(0o755)
    script = tmp_path / "afl-gcc-fast"
    text = WRAPPER.read_text()
    assert text.count("\nexec ") == 1
    script.write_text(text.replace("\nexec ", '\necho "$AFL_CC" '))
    script.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    return subprocess.run([script, *arguments], cwd=tmp_path, env=env, capture_output=True, text=True, check=False)


def test_the_wrapper_follows_the_gcc_on_path(tmp_path):
    run = wrapper(tmp_path, "8", "-c", "a b.c")
    assert run.stdout == "/usr/bin/gcc /opt/spt/afl/gcc8/lib/afl/afl-gcc-fast -c a b.c -fno-record-gcc-switches\n"
    run = wrapper(tmp_path, "16.2.1", "-c", "x.c")
    assert run.stdout.startswith("/opt/rh/gcc-toolset-16/root/usr/bin/gcc /opt/spt/afl/gcc16/lib/afl/afl-gcc-fast ")
    run = wrapper(tmp_path, "15", "-c", "x.c")
    assert run.returncode == 1 and "GCC 8 and 16" in run.stderr


def test_the_wrapper_names_a_static_library_without_coverage(tmp_path):
    (tmp_path / "plain.a").write_bytes(b"plain")
    (tmp_path / "covered.a").write_bytes(b"\0__afl_area_ptr\0")
    run = wrapper(tmp_path, "8", "main.o", "plain.a", "covered.a", "-o", "x")
    assert run.returncode == 0 and run.stderr.count("warning") == 1 and "warning: plain.a was not" in run.stderr
    assert not wrapper(tmp_path, "8", "-c", "x.c", "plain.a").stderr


def afl_build(build, name, *marks, sanitizer=False):
    """A package of a program with the marks that AFL++'s compiler leaves. It is not really instrumented."""
    texts = ["__AFL_SHM_ID", *marks, *(["__asan_init"] if sanitizer else [])]
    (build / f"{name}.c").write_text("".join(f'__attribute__((used)) static const char m{n}[] = "{text}";\n' for n, text in enumerate(texts))
                                     + "int parse(const char *);\nint main(int c, char **v) { return parse(v[c - 1]); }\n")
    gcc(build, f"{name}.c", "libparse.so.1", "-o", name)
    return build / name


def test_a_package_takes_other_builds_along(build, tmp_path, monkeypatch):
    monkeypatch.setenv("LD_LIBRARY_PATH", str(build))
    target = afl_build(build, "app", sanitizer=True)
    gcc(build, "main.c", "libparse.so.1", "-o", "normal")
    packages = {}
    for name, program in (("plain", afl_build(build, "app-plain")), ("cmplog", afl_build(build, "app-cmplog", "__cmplog_ins_hook1")),
                          ("asan", target), ("normal", build / "normal")):
        packages[name] = tmp_path / name
        fuzz_package.create(program, packages[name], [])
    output = tmp_path / "all"

    def refused_with(**variants):
        with pytest.raises(fuzz_package.PackageError) as error:
            fuzz_package.create(target, output, [], variants)
        assert not output.exists()
        return error.value.code

    assert refused_with(plain=packages["asan"]) == "VARIANT_HAS_SANITIZER"
    assert refused_with(plain=packages["normal"]) == "VARIANT_NOT_INSTRUMENTED"
    assert refused_with(cmplog=packages["plain"]) == "VARIANT_NOT_CMPLOG"
    assert refused_with(plain=build / "app-plain") == "PACKAGE_MISSING"

    fuzz_package.create(target, output, [], {name: packages[name] for name in ("plain", "cmplog")})
    package = fuzz_package.verify(output)
    assert package.target == output / "bin/app" and package.variants == {
        "plain": (output / "bin-plain/app-plain", output / "lib-plain"), "cmplog": (output / "bin-cmplog/app-cmplog", output / "lib-cmplog")}
    for name, (program, libraries) in package.variants.items():
        assert program.read_bytes() == (build / f"app-{name}").read_bytes() and (libraries / "libparse.so.1").is_file()
    # A changed file of another build counts as much as one of the target.
    with (output / "lib-plain/libparse.so.1").open("ab") as stream:
        stream.write(b"x")
    assert refused(output)[0] == "PACKAGE_CHANGED"
