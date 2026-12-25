# images/frontend-browser/Dockerfile
# Chromium and Firefox for Playwright, on Rocky Linux 8.10, for offline checks of a built UI.
# The browsers match the Playwright version in requirements/frontend/package-lock.json. The Playwright package itself
# is not in the image: the project under test brings it, in the same version.

# Playwright publishes no build for Rocky Linux 8. Its Ubuntu 22.04 Chromium runs with Rocky's libraries. Its Firefox
# also needs a newer libstdc++, which is added below for Firefox only. Its WebKit needs a newer glibc, so it is absent.
# Linux x86-64 only. Build with the repository root as context, connected. Needs BuildKit (Docker 23 or later) or podman build.

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732 AS runtime

# The pinned base carries the packages of its release. Upgrade them first, in this layer, so that the image gets
# Rocky's current fixes and frontend-browser-rpms.txt lists what is really installed.
# With site repository files, dnf reads only those, keeps its cache and logs in memory, and checks every signature.
# An error in listing them stops the build. frontend-browser-repos.txt names the repositories enabled for dnf, with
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
        alsa-lib \
        at-spi2-atk \
        at-spi2-core \
        atk \
        cairo \
        cups-libs \
        dbus-glib \
        dejavu-sans-fonts \
        google-noto-emoji-color-fonts \
        google-noto-sans-cjk-ttc-fonts \
        gtk3 \
        liberation-fonts \
        libX11 \
        libX11-xcb \
        libXcomposite \
        libXcursor \
        libXdamage \
        libXext \
        libXfixes \
        libXi \
        libXrandr \
        libXrender \
        libXt \
        libdrm \
        libxcb \
        libxkbcommon \
        mesa-libgbm \
        nodejs \
        nodejs-full-i18n \
        npm \
        nspr \
        nss \
        pango \
        unzip \
        zstd \
    && mkdir -p /opt/spt \
    && dnf -q "$@" repolist --enabled -v \
        | awk '$1 == "Repo-id" { id = $3 } $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 } \
            END { for (id in url) { u = url[id]; sub(/,$/, "", u); sub(/[?#].*/, "", u); i = index(u, "://"); \
                if (i) { rest = substr(u, i + 3); sub(/^[^\/]*@/, "", rest); u = substr(u, 1, i + 2) rest } \
                print id, u } }' \
        | LC_ALL=C sort > /opt/spt/frontend-browser-repos.txt \
    && test -s /opt/spt/frontend-browser-repos.txt \
    && dnf clean all \
    && rpm -qa > /opt/spt/frontend-browser-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/frontend-browser-rpms.txt /opt/spt/frontend-browser-rpms.txt \
    && chmod 0755 /opt/spt \
    && chmod 0644 /opt/spt/frontend-browser-rpms.txt /opt/spt/frontend-browser-repos.txt

# The connected stage: the browsers from Playwright's download server, the libraries from conda-forge.
FROM runtime AS browsers

# SHA-256 of the sorted checksum list of all browser files. Playwright checks no checksum itself. After a change of
# version the build stops and prints the new value.
ARG BROWSERS_SHA256=fbf938ba472cb3ca617cd761a4dfcc01606a04e6f903c10515fe1231658f86df

# conda-forge builds these for glibc 2.17 and later.
ARG LIBSTDCXX=libstdcxx-14.4.0-h934c35e_8
ARG LIBSTDCXX_SHA256=c72b528b5e2a4ee041d6acd5377926f9c2eed2dc583f1bdbb69f389351d4d22d
ARG LIBGCC=libgcc-14.4.0-hecc6394_8
ARG LIBGCC_SHA256=b189a4f7dd003385208989f49a81ffe94b38c3aec91f7c51b1cc9b3cd1025907

WORKDIR /runner
COPY requirements/frontend/package.json requirements/frontend/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
    && PLAYWRIGHT_BROWSERS_PATH=/ms-playwright PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu22.04-x64 \
        PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS=1 node node_modules/playwright/cli.js install chromium firefox \
    && rm -rf /ms-playwright/.links \
    && cd /ms-playwright \
    && test -z "$(find . ! -type f ! -type d)" \
    && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > /tmp/browsers.sha256 \
    && printf '%s  /tmp/browsers.sha256\n' "$BROWSERS_SHA256" > /tmp/expected \
    && if ! sha256sum --check --status /tmp/expected; then \
        echo "The browser files differ from BROWSERS_SHA256. Their value is:" >&2; \
        sha256sum /tmp/browsers.sha256 >&2; \
        exit 1; \
    fi

# Firefox starts through a small script that points it at the libraries. Its own processes inherit that. Chromium and
# Node keep Rocky's libstdc++.
RUN mkdir /tmp/libs \
    && cd /tmp/libs \
    && for name in "$LIBSTDCXX" "$LIBGCC"; do \
        curl -fsSL --retry 3 -o "$name.conda" "https://conda.anaconda.org/conda-forge/linux-64/$name.conda" || exit 1; \
    done \
    && printf '%s  %s.conda\n' "$LIBSTDCXX_SHA256" "$LIBSTDCXX" "$LIBGCC_SHA256" "$LIBGCC" | sha256sum --check - \
    && for name in "$LIBSTDCXX" "$LIBGCC"; do \
        unzip -q "$name.conda" "pkg-$name.tar.zst" && zstd -q -d "pkg-$name.tar.zst" \
        && tar -xf "pkg-$name.tar" || exit 1; \
    done \
    && set -- /ms-playwright/firefox-*/firefox \
    && test -x "$1/firefox" && test -x "$1/firefox-bin" \
    && mkdir "$1/spt-libs" \
    && cp -L lib/libgcc_s.so.1 lib/libstdc++.so.6 "$1/spt-libs/" \
    && printf '%s\n' "$LIBSTDCXX.conda $LIBSTDCXX_SHA256" "$LIBGCC.conda $LIBGCC_SHA256" > "$1/spt-libs/SOURCES" \
    && rm "$1/firefox" \
    && printf '%s\n' '#!/bin/sh' 'here=$(dirname "$(readlink -f "$0")")' \
        'LD_LIBRARY_PATH=$here/spt-libs exec "$here/firefox-bin" "$@"' > "$1/firefox" \
    && chmod 0755 "$1/firefox" \
    && chmod -R a+rX /ms-playwright

COPY --chmod=0644 images/frontend-browser/check.cjs ./

FROM runtime

LABEL org.opencontainers.image.description="SPT Chromium and Firefox for Playwright, on Rocky Linux 8"

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu22.04-x64

COPY --from=browsers /ms-playwright/ /ms-playwright/

RUN groupadd --gid 1001 spt \
    && useradd --uid 1001 --gid 1001 --create-home --shell /bin/bash spt

USER spt

# Start both browsers as the image runs them: without a network and without root.
RUN --network=none --mount=type=bind,from=browsers,source=/runner,target=/runner --mount=type=tmpfs,target=/tmp \
    cd /runner && HOME=/tmp node check.cjs

WORKDIR /workspace

CMD ["node", "--version"]
