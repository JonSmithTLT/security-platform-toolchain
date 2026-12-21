# images/frontend-node-toolchain/Dockerfile
# Node 22 frontend dependency/cache carrier for the Phase 9 UI of the downstream web application.
# This is both a toolchain image and a transport artifact for offline npm cache
# contents, package manifests, lockfile, checksums, and manifest metadata.

FROM docker.io/library/node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

LABEL org.opencontainers.image.description="SPT Node 22 frontend toolchain with Phase 9 npm dependency cache"

ENV SPT_FRONTEND_NPM_CACHE=/opt/spt-frontend/npm-cache \
    npm_config_cache=/opt/spt-frontend/npm-cache \
    npm_config_audit=false \
    npm_config_fund=false \
    npm_config_update_notifier=false

COPY data-bundles/sources/frontend-npm/node22/npm-cache/ /opt/spt-frontend/npm-cache/
# Check the reviewed inputs against the fetcher's checksums, even for a direct build.
COPY requirements/frontend/package.json requirements/frontend/package-lock.json /opt/spt-frontend/package/
COPY data-bundles/sources/frontend-npm/node22/frontend-npm-manifest.json /opt/spt-frontend/frontend-npm-manifest.json
COPY data-bundles/sources/frontend-npm/node22/SHA256SUMS /opt/spt-frontend/SHA256SUMS

# COPY can preserve mode 0600 from the builder. Make the packaged inputs
# readable by a mapped receiver UID without changing the source checkout.
RUN corepack enable \
    && node --version \
    && npm --version \
    && cd /opt/spt-frontend \
    && chmod 0644 package/package.json package/package-lock.json frontend-npm-manifest.json SHA256SUMS \
    && find npm-cache -type d ! -perm -055 -exec chmod 0755 {} + \
    && find npm-cache -type f ! -perm -044 -exec chmod 0644 {} + \
    && sha256sum --check --quiet SHA256SUMS

WORKDIR /workspace

CMD ["node", "--version"]
