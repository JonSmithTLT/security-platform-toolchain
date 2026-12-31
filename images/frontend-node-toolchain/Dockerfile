# images/frontend-node-toolchain/Dockerfile
# Node 22 with the npm packages to build and check a React web app without internet.
# This is both a toolchain image and a transport artifact for offline npm cache
# contents, package manifests, lockfile, checksums, and manifest metadata.

# Node and npm come from images/tools-base/Dockerfile.node, which frontend-browser starts from too. Nothing here needs
# the network. Build with the repository root as context.
ARG NODE_IMAGE=registry.internal/security-platform/spt-node:latest

# Vite, Vitest and the Playwright runner, from the packages of the cache.
FROM ${NODE_IMAGE} AS tools
USER root
COPY data-bundles/sources/frontend-npm/node22/npm-cache/ /cache/
COPY requirements/frontend/package.json requirements/frontend/package-lock.json /installed/
COPY common/frontend/ /programs/
RUN --network=none cd /installed \
    && npm ci --offline --ignore-scripts --no-audit --no-fund --cache /cache \
    && node /programs/pick-tools.cjs package-lock.json /installed/node_modules /tools

FROM ${NODE_IMAGE}

LABEL org.opencontainers.image.description="SPT Node 22 frontend toolchain with npm dependency cache"

ENV SPT_FRONTEND_NPM_CACHE=/opt/spt-frontend/npm-cache \
    npm_config_cache=/opt/spt-frontend/npm-cache \
    npm_config_audit=false \
    npm_config_fund=false \
    npm_config_update_notifier=false \
    npm_config_prefer_offline=true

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

# Above every project, so that one without an install finds them. They belong to root: npm and Vite would write there.
COPY --from=tools /tools/ /node_modules/
COPY --chmod=0755 common/frontend/ /opt/spt-frontend/programs/
# npm-fill.cjs puts lists into the cache, and npm rewrites one when it reads it. So every user may write into the
# folders of the cache. It stays in the container. Only the folders: a new mode on a file would store the file again.
ARG SPT_VERSION=unknown
RUN --network=none cd /opt/spt-frontend \
    && for name in vite vitest playwright; do ln -s /opt/spt-frontend/programs/launch.sh "/usr/local/bin/$name"; done \
    && ln -s /opt/spt-frontend/programs/npm.sh /usr/local/bin/npm \
    && ln -s /opt/spt-frontend/programs/version.cjs /usr/local/bin/spt-frontend-version \
    && node programs/npm-lists.cjs lists.json package/package-lock.json package/package-lock-1.0.json \
    && spt-frontend-version --write frontend-node-toolchain "$SPT_VERSION" \
    && chmod -R a+rX,go-w /node_modules lists.json version.json \
    && chmod -R a+rX npm-cache \
    && find npm-cache -type d -exec chmod 0777 {} +

WORKDIR /workspace

CMD ["/opt/spt-frontend/programs/start.sh"]
