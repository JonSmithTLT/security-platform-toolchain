# syntax=docker/dockerfile:1
# images/python-runtime/Dockerfile
# Python 3.12 runtime with the core-python wheels installed, on the Rocky Linux 8 tools base.
# Downstream tool images that need Python utilities inherit from this, so they get requests, pyyaml, click, rich,
# jsonschema and the rest without each image installing them again.
#
# Requires spt-tools-base and spt-python-wheelhouse-py312 to be built first:
#   make tools-base python-wheelhouse-image && make python-runtime

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest
ARG WHEELHOUSE_IMAGE=registry.internal/security-platform/spt-python-wheelhouse-py312:latest

FROM ${WHEELHOUSE_IMAGE} AS wheelhouse
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT Python 3.12 runtime base with core-python pre-installed"

USER root

# Rocky's Python leaves /usr/local out of its path when it runs with -I, so packages that pip puts there are not
# found. An environment of its own is found with and without -I, and leaves the base's packages alone.
ENV VIRTUAL_ENV=/opt/spt/python \
    PATH=/opt/spt/python/bin:$PATH

COPY --from=wheelhouse /wheelhouse/py312/core-python/ /tmp/spt-wheels/
COPY --from=wheelhouse /requirements/py312/core-python.lock /tmp/spt-wheels/

RUN python3.12 -m venv "$VIRTUAL_ENV" \
    && python3 --version \
    && python3 -c "import ssl; print(ssl.OPENSSL_VERSION)" \
    && python3 -m pip install \
        --no-cache-dir \
        --no-index \
        --find-links /tmp/spt-wheels/ \
        -r /tmp/spt-wheels/core-python.lock \
    && rm -rf /tmp/spt-wheels

USER spt
