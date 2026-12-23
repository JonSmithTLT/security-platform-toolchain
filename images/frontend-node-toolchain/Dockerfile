# images/frontend-node-toolchain/Dockerfile
# Node 22 frontend dependency/cache carrier for the UI of the downstream web application.
# This is both a toolchain image and a transport artifact for offline npm cache
# contents, package manifests, lockfile, checksums, and manifest metadata.

# Node and npm come from Rocky Linux 8.10, module stream nodejs:22. The fetcher builds only the first Rocky stage,
# named node, and runs npm in it. Build with the repository root as context. Needs BuildKit (Docker 23 or later) or
# podman build.

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

FROM docker.io/library/rockylinux:8.10@sha256:d4eb7e54a7d6ca9b6409975c94fea6f03b351f9da7806808601f548b2a881d5b AS node

# The pinned base carries the packages of its release. Upgrade them first, in this layer, so that the image gets
# Rocky's current fixes and frontend-node-rpms.txt lists what is really installed.
# With site repository files, dnf reads only those, keeps its cache and logs in memory, and checks every signature.
# An error in listing them stops the build. frontend-node-repos.txt names the repositories enabled for dnf, with
# their URLs but without user names, passwords, queries or fragments. The URL paths stay.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    set -- \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False upgrade \
    && dnf -y "$@" module enable nodejs:22 \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        ca-certificates \
        findutils \
        nodejs \
        nodejs-full-i18n \
        npm \
    && mkdir -p /opt/spt \
    && dnf -q "$@" repolist --enabled -v \
        | awk '$1 == "Repo-id" { id = $3 } $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 } \
            END { for (id in url) { u = url[id]; sub(/,$/, "", u); sub(/[?#].*/, "", u); i = index(u, "://"); \
                if (i) { rest = substr(u, i + 3); sub(/^[^\/]*@/, "", rest); u = substr(u, 1, i + 2) rest } \
                print id, u } }' \
        | LC_ALL=C sort > /opt/spt/frontend-node-repos.txt \
    && test -s /opt/spt/frontend-node-repos.txt \
    && dnf clean all \
    && rpm -qa > /opt/spt/frontend-node-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/frontend-node-rpms.txt /opt/spt/frontend-node-rpms.txt \
    && chmod 0755 /opt/spt \
    && chmod 0644 /opt/spt/frontend-node-rpms.txt /opt/spt/frontend-node-repos.txt

# Nothing below needs the network.
FROM node

LABEL org.opencontainers.image.description="SPT Node 22 frontend toolchain with npm dependency cache"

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
RUN --network=none node --version \
    && npm --version \
    && cd /opt/spt-frontend \
    && chmod 0644 package/package.json package/package-lock.json frontend-npm-manifest.json SHA256SUMS \
    && find npm-cache -type d ! -perm -055 -exec chmod 0755 {} + \
    && find npm-cache -type f ! -perm -044 -exec chmod 0644 {} + \
    && sha256sum --check --quiet SHA256SUMS

WORKDIR /workspace

CMD ["node", "--version"]
