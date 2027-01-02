# images/tools-base/Dockerfile
# The one Rocky Linux 8.10 base of every image here: Python 3.12, git, jq, curl, tini, the shared scripts and schemas,
# and the non-root user.
# Build with the repository root as context. Needs BuildKit (Docker 23 or later) or podman build.

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732 AS updated

# The pinned base carries the packages of its release, and spt-packages upgrades them.
# git-core is git without its Perl commands.
# alternatives --set keeps python3 on 3.12 when a child image installs a package that needs Rocky's python36.
COPY common/spt-packages.sh /usr/local/bin/spt-packages
RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
    sed -i 's/\r$//' /usr/local/bin/spt-packages \
    && chmod 0755 /usr/local/bin/spt-packages \
    && spt-packages install tools-base \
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
    && alternatives --set python3 /usr/bin/python3.12 \
    && groupadd --gid 1001 spt \
    && useradd --uid 1001 --gid spt --shell /bin/bash --create-home spt \
    && sed -i -E 's/^(passwd|group):.*/& spt/' /etc/nsswitch.conf \
    && test "$(grep -cE '^(passwd|group):.* files.* spt$' /etc/nsswitch.conf)" = 2

# What the last word above names: a name for the user that people run the image with. Only this stage has a compiler.
FROM updated AS own-name
COPY images/tools-base/own-name.c /tmp/own-name.c
RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
    spt-packages install own-name gcc \
    && gcc -O2 -Wall -Wextra -Werror -shared -fPIC -fvisibility=hidden -Wl,-soname,libnss_spt.so.2,-z,relro,-z,now \
        -o /tmp/libnss_spt.so.2 /tmp/own-name.c \
    && chmod 0755 /tmp/libnss_spt.so.2

# One layer with the upgraded system. On top of the pinned base, the old copy of each upgraded file would stay in every
# image, about 150 MB. A layer that all images start with is stored and downloaded once.
FROM scratch
COPY --from=updated / /
COPY --from=own-name /tmp/libnss_spt.so.2 /usr/lib64/libnss_spt.so.2

LABEL org.opencontainers.image.source="https://github.com/JonSmithTLT/security-platform-toolchain" \
      org.opencontainers.image.description="SPT Rocky Linux 8.10 base image" \
      org.opencontainers.image.licenses="MIT"

ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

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
# The form of every SPT answer, which emit-job-report gives to its report.
COPY --chmod=0644 commands/answer.py commands/command_help.py commands/job_answers.py /usr/local/lib/spt/
COPY schemas/             /usr/local/share/spt/schemas/

RUN sed -i 's/\r$//' \
        /usr/local/lib/spt/logging.sh \
        /usr/local/bin/entrypoint.sh \
        /usr/local/bin/emit-job-report \
        /usr/local/bin/emit-artifact-manifest \
    && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/emit-job-report /usr/local/bin/emit-artifact-manifest \
        /usr/local/share/spt/schemas \
    && chmod 0644 /usr/local/lib/spt/logging.sh /usr/local/share/spt/schemas/*.schema.json

# No VOLUME here: every image that starts from this one would have it too, and cannot take it away.
WORKDIR /workspace

USER spt

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["/bin/bash"]
