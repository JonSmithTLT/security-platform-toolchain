# images/secrets/Dockerfile
# Secret scanning with gitleaks. TruffleHog is installed but not qualified.

ARG BASE_IMAGE=registry.internal/security-platform/spt-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT secrets scanning image"

USER root

# Keep gitleaks equal to the pin in .github/ci/check.sh.
# Change the version and its checksum together.
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG TRUFFLEHOG_VERSION=3.79.0

RUN curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --output /tmp/gitleaks.tar.gz \
        "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    && printf '%s  %s\n' "${GITLEAKS_SHA256}" /tmp/gitleaks.tar.gz | sha256sum --check --strict - \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && rm -f /tmp/gitleaks.tar.gz \
    && curl -fsSL \
    "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" \
    | tar -xz -C /usr/local/bin trufflehog

COPY images/secrets/gitleaks.toml /usr/local/share/spt/secrets/gitleaks.toml
COPY images/secrets/run-secrets.sh /usr/local/bin/run-secrets
RUN sed -i 's/\r$//' /usr/local/bin/run-secrets /usr/local/share/spt/secrets/gitleaks.toml \
    && chmod 0755 /usr/local/bin/run-secrets /usr/local/share/spt/secrets \
    && chmod 0644 /usr/local/share/spt/secrets/gitleaks.toml

USER spt

ENV TARGET_REPO=/workspace \
    ARTIFACTS_DIR=/artifacts \
    SECRETS_TOOLS=gitleaks

CMD ["run-secrets"]
