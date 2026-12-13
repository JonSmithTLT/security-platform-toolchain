# images/frontend-node-toolchain/Dockerfile
# Node 22 frontend dependency/cache carrier for the Phase 9 REVELATIONS UI.
# This is both a toolchain image and a transport artifact for offline npm cache
# contents, package manifests, lockfile, checksums, and manifest metadata.

FROM docker.io/library/node:26-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f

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

RUN corepack enable \
    && node --version \
    && npm --version \
    && cd /opt/spt-frontend \
    && sha256sum --check --quiet SHA256SUMS

WORKDIR /workspace

CMD ["node", "--version"]
