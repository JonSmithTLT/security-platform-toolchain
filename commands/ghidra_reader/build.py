"""Build an isolated reader candidate from local, previously verified assets."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import profile


RECIPE = "images/ghidra-reader/Dockerfile"
BASE_RECIPE = "images/tools-base/Dockerfile"
SOURCES = (
    "commands/ghidra_reader/__main__.py",
    "commands/ghidra_reader/compatibility.json",
    "commands/ghidra_reader/profile.py",
    "commands/ghidra_reader/install.py",
    "commands/ghidra_reader/runtime.py",
    "commands/ghidra_reader/replace.py",
    "commands/ghidra_reader/try_out.py",
    "commands/ghidra_reader/batch.py",
    "commands/ghidra_reader/local_batch.py",
    "commands/ghidra_reader/local_mcp.py",
    "commands/ghidra_reader/local_project.py",
    "commands/ghidra_reader/SptDataTypeReferenceFinder.java",
    "commands/ghidra_reader/SptKeepLogin.java",
    "commands/ghidra_reader/SptDescribe.java",
    "commands/ghidra_reader/SptFindFunctions.java",
    "commands/ghidra_reader/SptRepairSwitches.java",
    "commands/ghidra_reader/SptSwitchProof.java",
    "commands/ghidra_reader/SptSwitchDecompiler.java",
    "commands/ghidra_reader/SptCopyProgram.java",
    "commands/ghidra_reader/SptVerboseExport.java",
    "commands/ghidra_reader/global_access.py",
    "commands/ghidra_reader/pointer_access.py",
    "commands/ghidra_reader/trust.py",
    "commands/ghidra_reader/export_check.py",
    "commands/ghidra_reader/export_source.py",
    "commands/ghidra_reader/check_page.py",
    "commands/ghidra_reader/earlier.py",
    "commands/ghidra_reader/eh_frame.py",
    "commands/ghidra_reader/elf_symbols.py",
    "commands/ghidra_reader/verbose_export.py",
    "commands/ghidra_reader/screen.py",
    "commands/ghidra_reader/steps.py",
    "commands/ghidra_reader/facts.py",
    "commands/ghidra_reader/gaps.py",
    "commands/ghidra_reader/config.py",
    "commands/ghidra_reader/cores.py",
    "commands/ghidra_reader/answers.py",
    "commands/ghidra_reader/job_answers.py",
    "commands/ghidra_reader/responses.py",
    "commands/ghidra_reader/routes.py",
    "commands/ghidra_reader/saved.py",
    "commands/ghidra_reader/rebatch.py",
    "commands/ghidra_reader/research.py",
    "commands/ghidra_reader/research_find.py",
    "commands/ghidra_reader/pcode.py",
    "commands/ghidra_reader/research_data.py",
    "commands/ghidra_reader/research_fields.py",
    "commands/ghidra_reader/research_read.py",
    "commands/ghidra_reader/research_routes.py",
    "commands/ghidra_reader/service.py",
    "commands/ghidra_reader/session.py",
    "commands/ghidra_reader/shared.py",
    "commands/ghidra_reader/bridge.py",
    "commands/ghidra_reader/waiting.py",
    "commands/ghidra_sqlite.py",
    "commands/ghidra_sqlite.sql",
    "commands/search_index.py",
    "commands/search_links.py",
    "commands/search_text.py",
    "commands/mcp_http.py",
    "commands/replay_command.py",
    "commands/answer.py",
    "commands/command_help.py",
    "commands/job_answers.py",
    "commands/server_state.py",
    "commands/spt_settings.py",
    "commands/cores.py",
    "commands/replay_command.py",
    "commands/ghidra_reader/definitions.py",
    "commands/ghidra_reader/snapshot.py",
    "commands/ghidra_reader/checkpoint.py",
    "commands/ghidra_reader/diagnostics.py",
    "commands/ghidra_reader/supervisor.py",
    "commands/ghidra_reader/transport.py",
    "commands/ghidra_reader/wire.py",
    "common/emit-artifact-manifest.py",
    "common/emit-job-report.py",
    "common/result_screen.py",
    "common/spt_export.py",
    "common/terminal_ui.py",
    "common/write_export.py",
    "schemas/artifact-manifest.schema.json",
    "schemas/ghidra-global-access.schema.json",
    "schemas/ghidra-pointer-access.schema.json",
    "schemas/ghidra-verbose-manifest.schema.json",
    "schemas/ghidra-verbose-record.schema.json",
    "schemas/job-report.schema.json",
    "schemas/spt-export.schema.json",
    "schemas/tool-result.schema.json",
)


def stage(config, directory, context, *, base_image_id=None):
    """Only include the documented build inputs, even if invoked from a busy checkout."""
    verified = profile.verify(config, directory)
    app = context / "app"
    destination = context / "assets"
    (destination / "wheels").mkdir(parents=True)
    for key, path in verified.items():
        if key != "bridge":
            shutil.copyfile(path, destination / path.name)
    for wheel in (directory / "wheels").iterdir():
        shutil.copyfile(wheel, destination / "wheels" / wheel.name)

    dockerfile = context / "Dockerfile"
    shutil.copyfile(profile.ROOT / RECIPE, dockerfile)
    lock = profile.lock_path(config).relative_to(profile.ROOT)
    for name in [*SOURCES, lock]:
        target = app / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(profile.ROOT / name, target)
    record = app / profile.DEFAULT.relative_to(profile.ROOT)
    record.parent.mkdir(parents=True)
    record.write_text(json.dumps(config, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    # COPY retains the modes from the staging host. Keep application files readable by UID 1001.
    app.chmod(0o755)
    fingerprint = hashlib.sha256(dockerfile.read_bytes())
    for path in sorted(app.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
        if path.is_file():
            fingerprint.update(path.relative_to(app).as_posix().encode() + b"\0")
            fingerprint.update(bytes.fromhex(profile.digest(path)))
    # Record the full recipe, optional base image ID, and source fingerprint for machine-readable exports.
    if base_image_id is not None:
        fingerprint.update(b"base-image-id\0" + base_image_id.encode("utf-8") + b"\0")
    identity = fingerprint.hexdigest()
    stamp = app / "reader-build.sha256"
    stamp.write_text(identity + "\n", encoding="ascii")
    stamp.chmod(0o644)
    return "localhost/spt-ghidra-reader:" + identity[:24]


def build(config, directory, engine, *, base_image=None, spt_version=""):
    if not re.fullmatch(r"[\w.+-]{0,80}", spt_version):
        raise profile.Incompatible("invalid --spt-version")
    if base_image is not None:
        if not base_image or base_image.startswith("-") or any(ch.isspace() for ch in base_image):
            raise profile.Incompatible("invalid --base-image reference")
        base = base_image
    elif profile.uses_rocky_base(config):
        raise profile.Incompatible(
            f"Rocky 8 profile requires building {BASE_RECIPE} first and passing --base-image"
        )
    else:
        base = config["python"]["image"]
    # Require the selected image to be present and bind its immutable ID before staging.
    inspected = subprocess.run(
        [engine, "image", "inspect", "--format", "{{.Id}}", base],
        check=True, capture_output=True, text=True,
    )
    base_image_id = (inspected.stdout or "").strip() or None
    digest = profile.profile_id(config)
    with tempfile.TemporaryDirectory(prefix="reader-build-") as temp:
        context = Path(temp) / "context"
        tag = stage(config, directory, context, base_image_id=base_image_id)
        result = Path(temp) / "image.id"
        subprocess.run([
            engine, "build", "--network=none", "--pull=never" if engine == "podman" else "--pull=false",
            "--build-arg", "READER_BASE=" + base, "--build-arg", "PROFILE_SHA256=" + digest,
            "--build-arg", "SPT_VERSION=" + spt_version,
            "--iidfile", str(result), "--tag", tag, str(context),
        ], check=True, stdout=sys.stderr)
        return {"profile_sha256": digest, "tag": tag, "image_id": result.read_text().strip()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, default=profile.DEFAULT)
    parser.add_argument("--engine", choices=("podman", "docker"), default="docker")
    parser.add_argument("--base-image", default=None, help="pre-built local base image (required for Rocky 8 profiles)")
    parser.add_argument("--spt-version", default="", help="the version of SPT that the image says it belongs to")
    parser.add_argument("assets", type=Path)
    args = parser.parse_args()
    try:
        result = build(profile.load(args.profile), args.assets, args.engine, base_image=args.base_image, spt_version=args.spt_version)
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Reader build failed: {exc}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
