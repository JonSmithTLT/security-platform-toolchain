# images/scanners/Dockerfile
# The four checks in one image: secrets (gitleaks), lockfiles (OSV Scanner), images and folders (Grype), and package
# lists (Syft). Each has its own command. No vulnerability data is inside: mount it.

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT scanners: secrets, dependencies, images and SBOM"

USER root

# Change each version together with its checksum. A mismatch stops the build.
# Keep gitleaks equal to the pin in .github/ci/check.sh.
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
# The osv-scanner_linux_amd64 line of the release's osv-scanner_SHA256SUMS.
ARG OSV_SCANNER_VERSION=2.8.1
ARG OSV_SCANNER_SHA256=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
# The linux_amd64.tar.gz line of the release's grype_<version>_checksums.txt. If the new Grype reports another
# "Supported DB Schema" in `grype version`, also change SCHEMA_MAJOR in data-bundles/fetch/fetch-grype-db.sh.
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_SHA256=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
# The linux_amd64.tar.gz line of the release's syft_<version>_checksums.txt.
ARG SYFT_VERSION=1.58.0
ARG SYFT_SHA256=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8

RUN mkdir /tmp/tools \
    && cd /tmp/tools \
    && fetch() { \
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --output "$1" "https://github.com/$3" \
        && printf '%s  %s\n' "$2" "$1" | sha256sum --check --strict -; \
    } \
    && fetch gitleaks.tar.gz "${GITLEAKS_SHA256}" \
        "gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    && fetch osv-scanner "${OSV_SCANNER_SHA256}" \
        "google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
    && fetch grype.tar.gz "${GRYPE_SHA256}" \
        "anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
    && fetch syft.tar.gz "${SYFT_SHA256}" \
        "anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
    && tar -xzf gitleaks.tar.gz gitleaks \
    && tar -xzf grype.tar.gz grype \
    && tar -xzf syft.tar.gz syft \
    && install -m 0755 gitleaks osv-scanner grype syft /usr/local/bin/ \
    && rm -rf /tmp/tools

# What a person sees of a scan. The commands find it beside logging.sh.
COPY --chmod=0644 common/terminal_ui.py common/result_screen.py commands/replay_command.py images/scanners/scan_help.py images/scanners/scan_screen.py \
    images/scanners/not_scanned.py images/scanners/not-scanned.sh /usr/local/lib/spt/
COPY images/scanners/secrets/gitleaks.toml /usr/local/share/spt/secrets/gitleaks.toml
COPY images/scanners/secrets/run-secrets.sh /usr/local/bin/run-secrets
COPY --chmod=0644 images/scanners/secrets/archive_names.py /usr/local/lib/spt/archive_names.py
COPY images/scanners/osv-scanner/run-osv-scanner.sh /usr/local/bin/run-osv-scanner
COPY images/scanners/image-scanner/run-image-scanner.sh /usr/local/bin/run-image-scanner
COPY images/scanners/image-scanner/import-grype-db.sh /usr/local/bin/import-grype-db
COPY images/scanners/sbom/run-sbom.sh /usr/local/bin/run-sbom
COPY images/scanners/list-scanners.sh /usr/local/bin/list-scanners
RUN cd /usr/local/bin \
    && sed -i 's/\r$//' run-secrets run-osv-scanner run-image-scanner import-grype-db run-sbom list-scanners \
        /usr/local/share/spt/secrets/gitleaks.toml \
    && chmod 0755 run-secrets run-osv-scanner run-image-scanner import-grype-db run-sbom list-scanners \
        /usr/local/share/spt/secrets \
    && chmod 0644 /usr/local/share/spt/secrets/gitleaks.toml

USER spt

# run-image-scanner warns about a database older than IMAGE_SCAN_DB_WARN_DAYS and does not scan with one older than
# IMAGE_SCAN_DB_MAX_AGE_DAYS. Grype run directly accepts a database up to 90 days old (2160h), not only 5 days. Keep
# GRYPE_DB_MAX_ALLOWED_BUILT_AGE at IMAGE_SCAN_DB_MAX_AGE_DAYS times 24h.
ENV TARGET_REPO=/workspace \
    ARTIFACTS_DIR=/artifacts \
    SECRETS_TOOLS=gitleaks \
    OSV_OFFLINE=1 \
    OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db \
    IMAGE_SCAN_TARGET=/workspace \
    IMAGE_SCAN_DB_WARN_DAYS=35 \
    IMAGE_SCAN_DB_MAX_AGE_DAYS=90 \
    GRYPE_DB_CACHE_DIR=/grype-db \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_MAX_ALLOWED_BUILT_AGE=2160h \
    SBOM_FORMAT=cyclonedx-json \
    SYFT_CHECK_FOR_APP_UPDATE=false

VOLUME ["/artifacts"]

CMD ["list-scanners"]
