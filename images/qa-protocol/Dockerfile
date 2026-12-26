# Linux x86-64 image to fuzz network protocols (Boofuzz and Scapy on Rocky Linux 8.10).
# Build with the repository root as context.
# Needs BuildKit (Docker 23 or later) or podman build.
# The main RUN sets pipefail itself: Podman ignores SHELL when it writes OCI images (its default).

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
# The build still installs Boofuzz and Scapy from PyPI.
FROM scratch AS site-repos

# Application files, with modes normalized once (minimal Rocky 8.10 omits findutils).
FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732 AS app
COPY common/emit-artifact-manifest.py common/result_screen.py common/terminal_ui.py /opt/spt/common/
COPY commands/answer.py commands/job_answers.py commands/live_screen.py commands/qa_protocol.py commands/qa_protocol_findings.py commands/qa_protocol_record.py commands/qa_result.py commands/qa_tools.py commands/replay_command.py commands/spt_settings.py /opt/spt/commands/
COPY commands/qa_protocol_handshake.py commands/qa_protocol_hangs.py commands/qa_protocol_memory.py commands/qa_protocol_replay.py commands/qa_protocol_state.py /opt/spt/commands/
COPY commands/qa_protocol_transport.py commands/qa_protocol_watch.py /opt/spt/commands/
COPY commands/qa_protocol_fields.py commands/qa_protocol_boundary.py /opt/spt/commands/
COPY commands/file_jobs/workers/result-normalizers.py /opt/spt/commands/file_jobs/workers/
COPY examples/qa/protocol/ /opt/spt/examples/qa/protocol/
RUN /usr/libexec/platform-python -c 'import os, pathlib, stat; r = pathlib.Path("/opt/spt"); os.chmod(r, 0o755); [os.chmod(p, 0o755 if (p.is_dir() or (p.is_file() and (os.lstat(p).st_mode & stat.S_IXUSR))) else 0o644) for p in r.rglob("*") if not p.is_symlink()]'

FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732

LABEL org.opencontainers.image.description="SPT Rocky Linux 8.10 QA protocol image (Boofuzz, Scapy)"

# The pinned base carries the packages of its release. Upgrade them first, in this layer, so that the image gets
# Rocky's current fixes and qa-protocol-rpms.txt lists what is really installed.
# With site repository files, dnf reads only those, keeps its cache and logs in memory, and checks every signature.
# An error in listing them stops the build. qa-protocol-repos.txt names the repositories enabled for dnf, with their
# URLs but without user names, passwords, queries or fragments. The URL paths stay.
# Normalize the venv's modes in the same layer, keeping its scripts executable.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    set -euo pipefail \
    && set -- \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False upgrade \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        ca-certificates \
        python3.11 \
        python3.11-pip \
        shadow-utils \
        socat \
        sqlite \
        tcpdump \
    && mkdir -p /opt/spt/examples/qa/protocol \
    && dnf -q "$@" repolist --enabled -v \
        | awk '$1 == "Repo-id" { id = $3 } $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 } \
            END { for (id in url) { u = url[id]; sub(/,$/, "", u); sub(/[?#].*/, "", u); i = index(u, "://"); \
                if (i) { rest = substr(u, i + 3); sub(/^[^\/]*@/, "", rest); u = substr(u, 1, i + 2) rest } \
                print id, u } }' \
        | LC_ALL=C sort > /opt/spt/qa-protocol-repos.txt \
    && test -s /opt/spt/qa-protocol-repos.txt \
    && dnf clean all \
    && /usr/bin/python3.11 -m venv /opt/spt/venv \
    && /opt/spt/venv/bin/pip install --no-cache-dir --disable-pip-version-check \
        boofuzz==0.4.2 \
        scapy==2.8.0 \
    && /opt/spt/venv/bin/pip check \
    && /opt/spt/venv/bin/pip freeze > /opt/spt/qa-protocol-pip.txt \
    && LC_ALL=C sort -o /opt/spt/qa-protocol-pip.txt /opt/spt/qa-protocol-pip.txt \
    && groupadd --gid 1001 spt \
    && useradd --uid 1001 --gid spt --no-create-home --home-dir /tmp/spt spt \
    && rpm -qa > /opt/spt/qa-protocol-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/qa-protocol-rpms.txt /opt/spt/qa-protocol-rpms.txt \
    && /usr/bin/python3.11 -c 'import os, pathlib, stat; r = pathlib.Path("/opt/spt"); os.chmod(r, 0o755); [os.chmod(p, 0o755 if (p.is_dir() or (p.is_file() and (os.lstat(p).st_mode & stat.S_IXUSR))) else 0o644) for p in r.rglob("*") if not p.is_symlink()]'

COPY --from=app /opt/spt/ /opt/spt/

WORKDIR /opt/spt
ENV HOME=/tmp/spt
USER 1001:1001
ENTRYPOINT ["/opt/spt/venv/bin/python", "-I", "-B", "/opt/spt/commands/qa_protocol.py"]
CMD ["--help"]
