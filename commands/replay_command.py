"""The command that replays the crashes of a qa-native job, for its summary.

A container does not know the folders of the host that are mounted in it, but the kernel tells part of it: for each
mount, the path within its file system. Docker mounts its own /etc/hostname from /var/lib/docker/containers. When that
path shows in full, the file system is the root of the host, so the paths of the other mounts of the same file system
are paths of the host too. In any other case, such as a separate /home or Docker Desktop, the command has names in
capitals to replace.
"""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

REGISTRY = "registry.internal/security-platform"
# The same form as in scripts/spt_version.py. What it lets through is one plain word for a shell.
NAME = re.compile(r"[a-z0-9]+(?:(?:\.|-+)[a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
MOUNTINFO = Path("/proc/self/mountinfo")
ENGINE_FOLDERS = ("/var/lib/docker/containers/", "/var/lib/containers/storage/")
FUZZED = "/fuzzed"  # where the replay sees the output of the fuzzing job
CRASHES, HANGS = "results/fuzzing/evidence/crashes", "results/fuzzing/evidence/hangs"
SAYS = "runs each crash again, and says how many different bugs there are and where", "runs them again, and says where the program is when their time is over"   # with crashes, and with hangs alone
# What a -v option cannot take.
UNFIT = re.compile(r"[:\x00-\x1f\x7f-\x9f\ud800-\udfff]")  # the last are bytes that are no UTF-8


def image(name: str) -> str:
    """The name of an SPT image in a command for a person. A container can't see its own, so SPT_IMAGES can say it."""
    prefix = os.environ.get("SPT_IMAGES", "")
    return f"{prefix if NAME.fullmatch(prefix) else REGISTRY}/spt-{name}:latest"


class Mount(NamedTuple):
    place: str  # in the container
    device: str
    source: str  # within the file system of the device


def read_mounts(text: str) -> list[Mount]:
    """The mounts of /proc/self/mountinfo, in which a space is \\040."""
    mounts = []
    for line in text.splitlines():
        words = [re.sub(r"\\([0-7]{3})", lambda found: chr(int(found[1], 8)), word) for word in line.split(" ")]
        if len(words) > 4:
            mounts.append(Mount(words[4], words[2], words[3]))
    return mounts


def mount_of(path: str, mounts: Sequence[Mount]) -> Mount | None:
    """The mount that holds a path. None for a path of the image itself."""
    holds = [mount for mount in mounts if mount.place != "/" and (path + "/").startswith(mount.place.rstrip("/") + "/")]
    return max(reversed(holds), key=lambda mount: len(mount.place)) if holds else None


def variable(place: str) -> str:
    return re.sub("[^A-Z0-9]+", "_", place.upper()).strip("_")


def host_folder(mount: Mount, mounts: Sequence[Mount]) -> str:
    """The folder of the host behind a mount, or "" when that is not certain. HOST_ARTIFACTS, for /artifacts, and the like can name it."""
    named = os.environ.get(f"HOST_{variable(mount.place)}", "")
    if named.startswith("/") and not UNFIT.search(named):
        return named
    shown = any(other.place == "/etc/hostname" and other.device == mount.device and other.source.startswith(ENGINE_FOLDERS)
                for other in mounts)
    return mount.source if shown and not UNFIT.search(mount.source) else ""


def lines(
    *, job_id: str, artifacts: Path, target: Path, package: Path | None, target_args: Sequence[str],
    max_allocation_mb: int | None, timeout: str | int | None = None, mounts: Sequence[Mount] | None = None, hangs: bool = False, slow_after: float | None = None,
) -> list[str]:
    """The part of a summary that says how to replay the crashes, or the hangs if there is nothing else. max_allocation_mb is None for the default limit.

    timeout is the one for each input in spt.toml, which the replay itself can't see. slow_after is how long the fuzzer let an input take, or None if the
    replay does not wait that long.
    """
    says = SAYS[hangs]
    if hangs and slow_after:
        from spt_settings import seconds_text   # The image of the scanners has this file without that one.

        says = f"runs them again, and says which still take longer than {seconds_text(slow_after)}, and where the program is then"
    if own := os.environ.get("SPT_REPLAY"):   # SPT started this job and knows its folders, so one short command does it.
        return ["", f"## Replay the {'hangs' if hangs else 'crashes'}", "", f"This builds the program from the source of now, {says}:",
                "", "```bash", own, "```"]
    if mounts is None:
        try:
            mounts = read_mounts(MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape"))
        except OSError:
            mounts = []
    output = mount_of(str(artifacts), mounts)
    if output is None or output.place != str(artifacts):
        return []  # not the container that the guide starts, so there is no such command
    program = package or target
    folders = []
    options = [f"--target-arg={arg}" for arg in target_args]
    if program.is_relative_to(artifacts):  # the job compiled it
        program = Path(FUZZED) / program.relative_to(artifacts)
    else:
        holder = mount_of(str(program), mounts)
        if holder is not None:
            folders.append((host_folder(holder, mounts), f"FOLDER_AT_{variable(holder.place)}", f"{holder.place}:ro"))
    fuzzed, name = host_folder(output, mounts), "FOLDER_AT_ARTIFACTS"
    folders += [(fuzzed, name, f"{FUZZED}:ro"), (fuzzed and f"{fuzzed}-replay", f"{name}-replay", "/artifacts")]
    # Without its own quotes a placeholder would be a name with a dash for the shell, which is fine too.
    volumes = [f"-v {shlex.quote(f'{folder or placeholder}:{place}')}" for folder, placeholder, place in folders]
    replayed = folders[-1][0] or folders[-1][1]
    if max_allocation_mb is not None:
        options.append(f"--max-allocation-mb={max_allocation_mb}")
    if program == (package or target):  # it sees the project, whose spt.toml can have other limits than this campaign
        options.append("--settings=none")
    if timeout is not None:
        options.append(f"--timeout={timeout}")
    if hangs and slow_after:
        options.append(f"--slow-after={slow_after:g}")
    command = [
        f"mkdir -p {shlex.quote(replayed)}",
        'docker run --rm -t --network none --user "$(id -u):$(id -g)" \\',
        f"    -e JOB_ID={shlex.quote(f'{job_id}-replay')} \\",
        *(f"    {volume} \\" for volume in volumes),
        f"    {image('qa-native')} \\",
        f"    replay {'--package' if package is not None else '--target'} {shlex.quote(str(program))} \\",
        *([f"    {shlex.join(options)} \\"] if options else []),
        f"    --cases {FUZZED}/{CRASHES if not hangs else HANGS}",
    ]
    unknown = [placeholder for folder, placeholder, _ in folders if not folder and not placeholder.endswith("-replay")]
    note = (["", "Replace " + " and ".join(
        f"{placeholder} with the full path of the folder that you mounted at {place.removesuffix(':ro') if place != f'{FUZZED}:ro' else '/artifacts'}"
        for folder, placeholder, place in folders if placeholder in unknown) + ". This container can't see it. " + "To have it filled in next time, start the job with " + " and ".join(
        f'-e HOST_{placeholder.removeprefix("FOLDER_AT_")}="FOLDER"' for placeholder in unknown) + "."] if unknown else [])
    text = ["", f"## Replay the {'hangs' if hangs else 'crashes'}", "", f"This {says}. If your image has another name, put it in:",
            "", "```bash", *command, "```", *note]
    try:
        "\n".join(text).encode("utf-8")
    except UnicodeEncodeError:  # in an argument of the target. The summary must not fail for that
        return []
    return text
