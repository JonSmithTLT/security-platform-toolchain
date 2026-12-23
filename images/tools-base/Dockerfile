# images/tools-base/Dockerfile
# Rocky Linux 8.10 base for the tool images: Python 3.12, git, jq, curl, tini, the shared scripts and schemas, and
# the non-root user. It has the same interface as images/base/Dockerfile, which is Ubuntu.
# Build with the repository root as context. Needs BuildKit (Docker 23 or later) or podman build.

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

FROM docker.io/library/rockylinux:8.10@sha256:d4eb7e54a7d6ca9b6409975c94fea6f03b351f9da7806808601f548b2a881d5b

LABEL org.opencontainers.image.source="https://github.com/JonSmithTLT/security-platform-toolchain" \
      org.opencontainers.image.description="SPT Rocky Linux 8.10 base for tool images" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The pinned base carries the packages of its release. Upgrade them first, in this layer, so that the image gets
# Rocky's current fixes and tools-base-rpms.txt lists what is really installed.
# With site repository files, dnf reads only those, keeps its cache and logs in memory, and checks every signature.
# An error in listing them stops the build. tools-base-repos.txt names the repositories enabled for dnf, with their
# URLs but without user names, passwords, queries or fragments. The URL paths stay.
# git-core is git without its Perl commands.
# alternatives --set keeps python3 on 3.12 when a child image installs a package that needs Rocky's python36.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    set -- \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False upgrade \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        ca-certificates \
        curl \
        findutils \
        git-core \
        gzip \
        jq \
        python3.12 \
        python3.12-pip \
        shadow-utils \
        tar \
        util-linux \
    && mkdir -p /opt/spt \
    && dnf -q "$@" repolist --enabled -v \
        | awk '$1 == "Repo-id" { id = $3 } $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 } \
            END { for (id in url) { u = url[id]; sub(/,$/, "", u); sub(/[?#].*/, "", u); i = index(u, "://"); \
                if (i) { rest = substr(u, i + 3); sub(/^[^\/]*@/, "", rest); u = substr(u, 1, i + 2) rest } \
                print id, u } }' \
        | LC_ALL=C sort > /opt/spt/tools-base-repos.txt \
    && test -s /opt/spt/tools-base-repos.txt \
    && dnf clean all \
    && alternatives --set python3 /usr/bin/python3.12 \
    && groupadd --gid 1001 spt \
    && useradd --uid 1001 --gid spt --shell /bin/bash --create-home spt \
    && rpm -qa > /opt/spt/tools-base-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/tools-base-rpms.txt /opt/spt/tools-base-rpms.txt \
    && chmod 0755 /opt/spt \
    && chmod 0644 /opt/spt/tools-base-rpms.txt /opt/spt/tools-base-repos.txt

# tini is not in Rocky's own repositories. Change the version and its checksum together: the checksum is the
# tini-static-amd64.sha256sum file of the release. A mismatch stops the build.
ARG TINI_VERSION=0.19.0
ARG TINI_SHA256=c5b0666b4cb676901f90dfcb37106783c5fe2077b04590973b885950611b30ee
RUN curl -fsSL --proto '=https' --proto-redir '=https' -o /tmp/tini \
        "https://github.com/krallin/tini/releases/download/v${TINI_VERSION}/tini-static-amd64" \
    && printf '%s  %s\n' "${TINI_SHA256}" /tmp/tini | sha256sum --check --strict - \
    && install -m 0755 /tmp/tini /usr/bin/tini \
    && rm -f /tmp/tini

# emit-job-report checks reports with jsonschema. The pins are those of requirements/py312/core-python.lock.
COPY images/tools-base/requirements.txt /tmp/requirements.txt
RUN python3.12 -m pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary=:all: --no-deps -r /tmp/requirements.txt \
    && python3.12 -m pip --disable-pip-version-check check \
    && rm -f /tmp/requirements.txt

# ── Shared scripts ──────────────────────────────────────────────────────────
RUN mkdir -p /usr/local/lib/spt /usr/local/share/spt/schemas /artifacts

COPY common/logging.sh    /usr/local/lib/spt/logging.sh
COPY common/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY common/emit-job-report.py /usr/local/bin/emit-job-report
COPY common/emit-artifact-manifest.py /usr/local/bin/emit-artifact-manifest
COPY common/spt-stub-tool.sh /usr/local/bin/spt-stub-tool
COPY schemas/             /usr/local/share/spt/schemas/

RUN sed -i 's/\r$//' \
        /usr/local/lib/spt/logging.sh \
        /usr/local/bin/entrypoint.sh \
        /usr/local/bin/emit-job-report \
        /usr/local/bin/emit-artifact-manifest \
        /usr/local/bin/spt-stub-tool \
    && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/emit-job-report /usr/local/bin/emit-artifact-manifest /usr/local/bin/spt-stub-tool \
        /usr/local/share/spt/schemas \
    && chmod 0644 /usr/local/lib/spt/logging.sh /usr/local/share/spt/schemas/*.schema.json

VOLUME ["/artifacts"]
WORKDIR /workspace

USER spt

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["/bin/bash"]
