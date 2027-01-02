"""Shared fixtures for exercising the installed batch commands on Linux."""

import os
import shutil
import subprocess
import signal
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
RUN = subprocess.run


@pytest.fixture(autouse=True)
def signals_as_before():
    """An export that ends ignores later stops, because its process ends too."""
    before = [(number, signal.getsignal(number)) for number in (signal.SIGINT, signal.SIGTERM)]
    yield
    for number, handler in before:
        signal.signal(number, handler)


@pytest.fixture(autouse=True)
def ghidra_answers(monkeypatch):
    """Turn each result of a Ghidra reader in any test into the answer that a client gets, and check its form."""
    if "commands.ghidra_reader.session" not in sys.modules:
        return
    import answers
    from commands.ghidra_reader import answers as forms
    from commands.ghidra_reader.session import Reader

    dispatch = Reader.dispatch

    async def checked(reader, tool, arguments):
        result = await dispatch(reader, tool, arguments)
        reply = forms.told(tool, arguments, result)
        assert (reply["error"] is None) == (result["error"] is None), "the answer was lost on its way out"
        # A tool that a test made up has no promised form.
        if tool != "find_sample":
            answers.check(reply)
        return result
    monkeypatch.setattr(Reader, "dispatch", checked)


@pytest.fixture
def installed(tmp_path):
    """Stage the image commands with only the installed library path relocated."""
    lib = tmp_path / "runtime"
    lib.mkdir()
    for module in ("common/logging.sh", "commands/answer.py", "commands/job_answers.py", "commands/text_form.py",
                   "commands/spt_settings.py", "commands/project_lists.py"):
        shutil.copy(ROOT / module, lib)
    for program in ("emit-job-report", "emit-artifact-manifest"):
        shutil.copy(ROOT / f"common/{program}.py", lib / program)
        (lib / program).chmod(0o700)
    for file in ("not_scanned.py", "not-scanned.sh"):
        text = (ROOT / "images/scanners" / file).read_text(encoding="utf-8")
        (lib / file).write_text(text.replace("/usr/local/lib/spt/", '"$SPT_LIB"/'), encoding="utf-8")
    for image in (
        "secrets", "osv-scanner", "image-scanner", "sbom", "text",
    ):
        directory = ROOT / "images/scanners" / image
        for program in directory.glob("*.py"):
            shutil.copy(program, lib)
        for program in directory.glob("*.sh"):
            script = program.read_text(encoding="utf-8").replace("/usr/local/lib/spt/", '"$SPT_LIB"/')
            target = lib / program.stem
            target.write_text(script, encoding="utf-8")
            target.chmod(0o700)

    def run(command, out, job_id, *words, cwd=tmp_path, check=True, **env):
        return RUN(
            [str(lib / command), *words], cwd=cwd, check=check, timeout=20, text=True, capture_output=True,
            env={
                "PATH": os.pathsep.join((str(lib), str(Path(sys.executable).parent), os.defpath)),
                "SPT_LIB": str(lib), "SPT_SCHEMA": str(ROOT / "schemas/job-report.schema.json"),
                "JOB_ID": job_id, "ARTIFACTS_DIR": str(out), **env,
            },
        )

    return run


@pytest.fixture
def rocky_jq(installed, tmp_path):
    """Put a jq before the host's that reads damaged files as Rocky Linux 8's jq 1.6 does."""
    program = tmp_path / "runtime/jq"
    program.write_text(f"""#!/bin/bash
# jq 1.6 ignores NUL bytes after a document, and prints nothing for a file that holds only white space.
file=${{!#}}
if [ $# -gt 1 ] && [ -f "$file" ]; then
    tr -d '\\000' < "$file" > {tmp_path}/jq-input
    grep -q '[^[:space:]]' {tmp_path}/jq-input || exit 0
    set -- "${{@:1:$#-1}}" {tmp_path}/jq-input
fi
exec {shutil.which("jq")} "$@"
""", encoding="utf-8")
    program.chmod(0o700)
