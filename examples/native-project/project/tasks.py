"""Build steps, output layout and test options. Everything lands in build/<type>/."""

import shutil
from pathlib import Path

from invoke import Exit, task

PROJECT = Path(__file__).resolve().parent
MODULES = ["bytes", "frame", "squeeze", "telemetry", "tool"]  # In build order.
BUILD_TYPES = {"debug": "Debug", "release": "Release"}
ZLIB = "/opt/thirdparty/zlib"  # Stored in the build container.


def folder(build_type):
    if build_type not in BUILD_TYPES:
        raise Exit(f"unknown build type {build_type}, use one of: {', '.join(BUILD_TYPES)}")
    return PROJECT / "build" / build_type


@task
def clean(c, build_type="debug"):
    """Delete the folder of one build type."""
    shutil.rmtree(folder(build_type), ignore_errors=True)


@task
def build(c, build_type="debug"):
    """Configure and compile the modules in order. CC and CXX select another compiler."""
    out = folder(build_type)
    for module in MODULES:
        c.run(f"cmake -S {PROJECT}/{module} -B {out}/{module} -G Ninja "
              f"-DCMAKE_BUILD_TYPE={BUILD_TYPES[build_type]} -DLIB_DIR={out}/lib64 -DMOCK_DIR={out}/mocks "
              f"-DTEST_DEBUG_DIR={out}/test-debug -DZLIB_DIR={ZLIB}", echo=True)
        c.run(f"cmake --build {out}/{module}")


@task
def test(c, build_type="debug"):
    """Run the tests of every module, even after a failure."""
    out = folder(build_type)
    failed = [module for module in MODULES
              if not c.run(f"ctest --test-dir {out}/{module} --no-tests=error --output-on-failure "
                           f"--output-junit {out}/test-results/{module}.xml", warn=True)]
    if failed:
        raise Exit(f"tests failed in: {', '.join(failed)}")


@task
def memcheck(c, build_type="debug"):
    """Run every test program under Valgrind, with one result file each."""
    out = folder(build_type)
    programs = sorted(out.glob("*/tests/test_*"))
    if not programs:
        raise Exit("no test programs, run the build task first")
    results = out / "memcheck"
    results.mkdir(exist_ok=True)
    failed = []
    with c.cd(results):
        for program in programs:
            if not c.run("valgrind --leak-check=full --error-exitcode=9 --xml=yes "
                         f"--xml-file={program.name}.xml {program}", warn=True, echo=True):
                failed.append(f"{results}/{program.name}.xml")
    if failed:
        raise Exit("memcheck failed, see:\n" + "\n".join(failed))


@task(default=True)
def everything(c, build_type="debug"):
    """Run all steps from a clean folder."""
    for step in (clean, build, test, memcheck):
        step(c, build_type)
