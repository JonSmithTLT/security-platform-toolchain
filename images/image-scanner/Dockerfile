# images/image-scanner/Dockerfile
# Offline container image scanning with Grype.

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT image scanner image"

USER root

# Change these two together. GRYPE_SHA256 is the linux_amd64.tar.gz line of
# the release's grype_<version>_checksums.txt. A mismatch stops the build.
# If the new Grype reports another "Supported DB Schema" in `grype version`,
# also change SCHEMA_MAJOR in data-bundles/fetch/fetch-grype-db.sh.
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
COPY images/image-scanner/import-grype-db.sh /usr/local/bin/import-grype-db
RUN sed -i 's/\r$//' /usr/local/bin/run-image-scanner /usr/local/bin/import-grype-db \
    && chmod +x /usr/local/bin/run-image-scanner /usr/local/bin/import-grype-db

USER spt

# run-image-scanner warns about a database older than IMAGE_SCAN_DB_WARN_DAYS
# and does not scan with one older than IMAGE_SCAN_DB_MAX_AGE_DAYS. Grype run
# directly accepts a database up to 90 days old (2160h), not only 5 days.
# Keep GRYPE_DB_MAX_ALLOWED_BUILT_AGE at IMAGE_SCAN_DB_MAX_AGE_DAYS times 24h.
ENV IMAGE_SCAN_TARGET=/workspace \
    IMAGE_SCAN_DB_WARN_DAYS=35 \
    IMAGE_SCAN_DB_MAX_AGE_DAYS=90 \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_CACHE_DIR=/opt/grype/db \
    GRYPE_DB_MAX_ALLOWED_BUILT_AGE=2160h \
    ARTIFACTS_DIR=/artifacts

CMD ["run-image-scanner"]
