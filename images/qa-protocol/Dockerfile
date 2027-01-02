# Linux x86-64 image to fuzz network protocols (Boofuzz and Scapy on Rocky Linux 8.10).
# Build with the repository root as context.
# Needs BuildKit (Docker 23 or later) or podman build.
# The main RUN sets pipefail itself: Podman ignores SHELL when it writes OCI images (its default).

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
# The build still installs Boofuzz, Scapy and what they need from PyPI.
FROM scratch AS site-repos

# Application files, with modes normalized once.
FROM ${BASE_IMAGE} AS app
USER root
COPY common/emit-artifact-manifest.py common/result_screen.py common/terminal_ui.py /opt/spt/common/
COPY commands/answer.py commands/command_help.py commands/job_answers.py commands/job_folder.py commands/live_screen.py commands/qa_protocol.py commands/qa_protocol_findings.py commands/qa_protocol_record.py commands/qa_result.py commands/qa_tools.py commands/replay_command.py commands/spt_settings.py /opt/spt/commands/
COPY commands/qa_protocol_handshake.py commands/qa_protocol_hangs.py commands/qa_protocol_memory.py commands/qa_protocol_replay.py commands/qa_protocol_state.py /opt/spt/commands/
COPY commands/qa_protocol_transport.py commands/qa_protocol_watch.py /opt/spt/commands/
COPY commands/qa_protocol_fields.py commands/qa_protocol_boundary.py /opt/spt/commands/
COPY commands/file_jobs/workers/result-normalizers.py /opt/spt/commands/file_jobs/workers/
COPY examples/qa/protocol/ /opt/spt/examples/qa/protocol/
RUN /usr/libexec/platform-python -c 'import os, pathlib, stat; r = pathlib.Path("/opt/spt"); os.chmod(r, 0o755); [os.chmod(p, 0o755 if (p.is_dir() or (p.is_file() and (os.lstat(p).st_mode & stat.S_IXUSR))) else 0o644) for p in r.rglob("*") if not p.is_symlink()]'

FROM ${BASE_IMAGE}
USER root

LABEL org.opencontainers.image.description="SPT Rocky Linux 8.10 QA protocol image (Boofuzz, Scapy)"

# qa-protocol-rpms.txt lists what is really installed. requirements.txt pins each Python package, also the ones that boofuzz and scapy need.
# Normalize the venv's modes in the same layer, keeping its scripts executable.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
    --mount=type=bind,source=images/qa-protocol/requirements.txt,target=/run/requirements.txt \
    set -euo pipefail \
    && spt-packages install qa-protocol \
        socat \
        sqlite \
        tcpdump \
    && mkdir -p /opt/spt/examples/qa/protocol \
    && /usr/bin/python3.12 -m venv /opt/spt/venv \
    && /opt/spt/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
        --require-hashes --only-binary=:all: --no-deps -r /run/requirements.txt \
    && /opt/spt/venv/bin/pip check \
    && /opt/spt/venv/bin/pip freeze > /opt/spt/qa-protocol-pip.txt \
    && LC_ALL=C sort -o /opt/spt/qa-protocol-pip.txt /opt/spt/qa-protocol-pip.txt \
    && /usr/bin/python3.12 -c 'import os, pathlib, stat; r = pathlib.Path("/opt/spt"); os.chmod(r, 0o755); [os.chmod(p, 0o755 if (p.is_dir() or (p.is_file() and (os.lstat(p).st_mode & stat.S_IXUSR))) else 0o644) for p in r.rglob("*") if not p.is_symlink()]'

COPY --from=app /opt/spt/ /opt/spt/

WORKDIR /opt/spt
ENV HOME=/tmp/spt
USER 1001:1001
ENTRYPOINT ["/opt/spt/venv/bin/python", "-I", "-B", "/opt/spt/commands/qa_protocol.py"]
CMD ["--help"]
