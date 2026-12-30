# images/frontend-node-toolchain/Dockerfile
# Node 22 with the npm packages to build and check a React web app without internet.
# This is both a toolchain image and a transport artifact for offline npm cache
# contents, package manifests, lockfile, checksums, and manifest metadata.

# Node and npm come from images/tools-base/Dockerfile.node, which frontend-browser starts from too. Nothing here needs
# the network. Build with the repository root as context.
ARG NODE_IMAGE=registry.internal/security-platform/spt-node:latest
FROM ${NODE_IMAGE}

LABEL org.opencontainers.image.description="SPT Node 22 frontend toolchain with npm dependency cache"

ENV SPT_FRONTEND_NPM_CACHE=/opt/spt-frontend/npm-cache \
    npm_config_cache=/opt/spt-frontend/npm-cache \
    npm_config_audit=false \
    npm_config_fund=false \
    npm_config_update_notifier=false

COPY data-bundles/sources/frontend-npm/node22/npm-cache/ /opt/spt-frontend/npm-cache/
# Check the reviewed inputs against the fetcher's checksums, even for a direct build.
COPY requirements/frontend/package.json requirements/frontend/package-lock.json \
    requirements/frontend/package-1.0.json requirements/frontend/package-lock-1.0.json /opt/spt-frontend/package/
COPY data-bundles/sources/frontend-npm/node22/frontend-npm-manifest.json /opt/spt-frontend/frontend-npm-manifest.json
COPY data-bundles/sources/frontend-npm/node22/SHA256SUMS /opt/spt-frontend/SHA256SUMS

# COPY can preserve mode 0600 from the builder. Make the packaged inputs
# readable by a mapped receiver UID without changing the source checkout.
RUN --network=none node --version \
    && npm --version \
    && cd /opt/spt-frontend \
    && chmod 0644 package/*.json frontend-npm-manifest.json SHA256SUMS \
    && find npm-cache -type d ! -perm -055 -exec chmod 0755 {} + \
    && find npm-cache -type f ! -perm -044 -exec chmod 0644 {} + \
    && sha256sum --check --quiet SHA256SUMS

WORKDIR /workspace

CMD ["node", "--version"]
