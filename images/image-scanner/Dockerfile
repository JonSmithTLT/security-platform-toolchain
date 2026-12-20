# images/image-scanner/Dockerfile
# Offline container image scanning with Grype.

ARG BASE_IMAGE=registry.internal/security-platform/spt-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT image scanner image"

USER root

# Change these two together. GRYPE_SHA256 is the linux_amd64.tar.gz line of
# the release's grype_<version>_checksums.txt. A mismatch stops the build.
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_SHA256=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
ENV GRYPE_DB_CACHE_DIR=/opt/grype/db
RUN mkdir -p "${GRYPE_DB_CACHE_DIR}" \
    && curl -fsSL --proto '=https' --proto-redir '=https' -o /tmp/grype.tar.gz \
        "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
    && printf '%s  %s\n' "${GRYPE_SHA256}" /tmp/grype.tar.gz | sha256sum --check --strict - \
    && tar -xzf /tmp/grype.tar.gz --no-same-owner -C /usr/local/bin grype \
    && rm -f /tmp/grype.tar.gz \
    && chmod 0755 /usr/local/bin/grype \
    && GRYPE_DB_AUTO_UPDATE=true grype db update \
    && chmod -R a+rX /opt/grype

COPY images/image-scanner/run-image-scanner.sh /usr/local/bin/run-image-scanner
RUN sed -i 's/\r$//' /usr/local/bin/run-image-scanner \
    && chmod +x /usr/local/bin/run-image-scanner

USER spt

ENV IMAGE_SCAN_TARGET=/workspace \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_CACHE_DIR=/opt/grype/db \
    ARTIFACTS_DIR=/artifacts

CMD ["run-image-scanner"]
