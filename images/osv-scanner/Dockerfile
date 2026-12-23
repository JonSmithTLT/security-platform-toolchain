# images/osv-scanner/Dockerfile
# Offline OSV dependency vulnerability scanning.

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT OSV scanner image"

USER root

# Change these two together. OSV_SCANNER_SHA256 is the osv-scanner_linux_amd64
# line of the release's osv-scanner_SHA256SUMS. A mismatch stops the build.
ARG OSV_SCANNER_VERSION=2.8.0
ARG OSV_SCANNER_SHA256=8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494
RUN curl -fsSL --proto '=https' --proto-redir '=https' -o /tmp/osv-scanner \
        "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
    && printf '%s  %s\n' "${OSV_SCANNER_SHA256}" /tmp/osv-scanner | sha256sum --check --strict - \
    && install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner \
    && rm -f /tmp/osv-scanner

COPY images/osv-scanner/run-osv-scanner.sh /usr/local/bin/run-osv-scanner
RUN sed -i 's/\r$//' /usr/local/bin/run-osv-scanner \
    && chmod +x /usr/local/bin/run-osv-scanner

USER spt

ENV TARGET_REPO=/workspace \
    OSV_OFFLINE=1 \
    OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db \
    ARTIFACTS_DIR=/artifacts

CMD ["run-osv-scanner"]
