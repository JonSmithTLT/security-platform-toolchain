# syntax=docker/dockerfile:1
# images/symbolic/Dockerfile
# Symbolic execution using angr on the CPython 3.12 runtime baseline.
# This angr release does not cap two packages that it needs in an older form:
# - bitstring 5 has no ConstBitStream, so "import angr" fails.
# - setuptools 82 has no pkg_resources. Unicorn imports it, and without it angr
#   turns its fast Unicorn engine off. Python 3.12 brings no setuptools itself.

ARG BASE_IMAGE=registry.internal/security-platform/spt-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT symbolic execution image"

USER root

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    --mount=type=cache,target=/root/.cache/pip \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        libffi-dev \
        libssl-dev \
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
