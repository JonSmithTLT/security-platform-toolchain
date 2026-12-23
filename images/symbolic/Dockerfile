# syntax=docker/dockerfile:1
# images/symbolic/Dockerfile
# Symbolic execution using angr on the CPython 3.12 runtime baseline.
# This angr release does not cap two packages that it needs in an older form:
# - bitstring 5 has no ConstBitStream, so "import angr" fails.
# - setuptools 82 has no pkg_resources. Unicorn imports it, and without it angr
#   turns its fast Unicorn engine off. Python 3.12 brings no setuptools itself.

ARG BASE_IMAGE=registry.internal/security-platform/spt-python-runtime:latest

# The site's dnf repository files, as for images/tools-base. Empty by default. Mounted only while dnf runs.
FROM scratch AS site-repos

FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT symbolic execution image"

USER root

RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    --mount=type=cache,target=/root/.cache/pip \
    set -- \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        gcc \
        gcc-c++ \
        libffi-devel \
        openssl-devel \
        python3.12-devel \
    && dnf clean all \
    && python3 -m pip install --disable-pip-version-check \
        "pycparser<2.23" \
        "bitstring<5" \
        "setuptools<82" \
        angr==9.2.127

COPY images/symbolic/run-symbolic.sh /usr/local/bin/run-symbolic
COPY images/symbolic/angr-explore.py /usr/local/lib/spt/angr-explore.py
RUN sed -i 's/\r$//' \
        /usr/local/bin/run-symbolic \
        /usr/local/lib/spt/angr-explore.py \
    && chmod +x /usr/local/bin/run-symbolic

USER spt

ENV SYMBOLIC_ENGINE=angr \
    TARGET_BINARY="" \
    SYMBOLIC_TIMEOUT=600 \
    ARTIFACTS_DIR=/artifacts

CMD ["run-symbolic"]
