# images/frontend/Dockerfile
# Everything to build, check and test a React web app without internet, in one container: Node 22 with npm, the npm
# packages of the lockfile, Vite, Vitest, Playwright, and Chromium and Firefox, on Rocky Linux 8.10.
#
# Build it with `make frontend`. `make frontend BROWSERS=no` stops at the stage no-browsers, for a site that needs no
# browser tests. That build has a tag of its own and says what it lacks.

# Playwright publishes no build for Rocky Linux 8. Its Ubuntu 22.04 Chromium runs with Rocky's libraries. Its Firefox
# also needs a newer libstdc++, which is added below for Firefox only. Its WebKit needs a newer glibc, so it is absent.
# Linux x86-64 only. Build with the repository root as context. Only the browsers need the network. Needs BuildKit
# (Docker 23 or later) or podman build.

# Node and npm come from images/tools-base/Dockerfile.node.
ARG NODE_IMAGE=registry.internal/security-platform/spt-node:latest

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

# Vite, Vitest and the Playwright runner, from the packages of the cache. They get their modes here: a chmod in a later
# layer can store each file a second time.
FROM ${NODE_IMAGE} AS tools
USER root
COPY data-bundles/sources/frontend-npm/node22/npm-cache/ /cache/
COPY requirements/frontend/package.json requirements/frontend/package-lock.json /installed/
COPY common/frontend/ /programs/
RUN --network=none cd /installed \
    && npm ci --offline --ignore-scripts --no-audit --no-fund --cache /cache \
    && node /programs/pick-tools.cjs package-lock.json /installed/node_modules /tools \
    && chmod -R a+rX,go-w /tools

# What both builds have.
FROM ${NODE_IMAGE} AS packages
# Root, as in Node's image: an image of a site's own that starts here can install more.
USER root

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

# Above every project, so that one without an install finds them. They belong to root: npm and Vite would write there.
COPY --from=tools /tools/ /node_modules/
COPY --chmod=0755 common/frontend/ /opt/spt-frontend/programs/
RUN --network=none cd /opt/spt-frontend \
    && for name in vite vitest playwright; do ln -s /opt/spt-frontend/programs/launch.sh "/usr/local/bin/$name"; done \
    && ln -s /opt/spt-frontend/programs/npm.cjs /usr/local/bin/npm \
    && ln -s /opt/spt-frontend/programs/version.cjs /usr/local/bin/spt-frontend-version \
    && node programs/npm-lists.cjs lists.json package/package-lock.json package/package-lock-1.0.json \
    && chmod a+r lists.json

WORKDIR /workspace

CMD ["/opt/spt-frontend/programs/start.sh"]

# ---- The build without browsers ends here: make frontend BROWSERS=no
FROM packages AS no-browsers
LABEL org.opencontainers.image.description="SPT frontend image, built without browsers. It is no image of an SPT release"
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/spt-frontend/no-browsers-in-this-build
ARG SPT_VERSION=unknown
RUN --network=none cd /opt/spt-frontend \
    && node programs/no-browsers.cjs "$SPT_VERSION" \
    && spt-frontend-version --write "$SPT_VERSION" \
    && chmod -R a+rX,go-w version.json no-browsers.txt "$PLAYWRIGHT_BROWSERS_PATH"

# ---- The browsers
FROM packages AS with-libraries

# frontend-rpms.txt lists what is really installed.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
    spt-packages install frontend \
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
        nspr \
        nss \
        pango \
        unzip \
        zstd

# The connected stage: the browsers from Playwright's download server, the libraries from conda-forge.
FROM with-libraries AS browsers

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
RUN npm ci --offline --ignore-scripts \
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

# Each browser starts through browser.sh, which says it where the libraries are missing. It points Firefox at the libraries
# from conda-forge. Chromium and Node keep Rocky's libstdc++.
COPY --chmod=0755 common/frontend/browser.sh /tmp/browser.sh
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
    && for browser in /ms-playwright/chromium-*/*/chrome /ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell \
        /ms-playwright/firefox-*/firefox/firefox; do \
        test -x "$browser" && mv "${browser%/*}" /ms-playwright/files && mkdir "${browser%/*}" \
        && mv /ms-playwright/files "${browser%/*}/files" && cp /tmp/browser.sh "$browser" || exit 1; \
    done \
    && set -- /ms-playwright/firefox-*/firefox \
    && test -x "$1/files/firefox-bin" && test -e "$1/files/libxul.so" \
    && mkdir "$1/spt-libs" \
    && cp -L lib/libgcc_s.so.1 lib/libstdc++.so.6 "$1/spt-libs/" \
    && printf '%s\n' "$LIBSTDCXX.conda $LIBSTDCXX_SHA256" "$LIBGCC.conda $LIBGCC_SHA256" > "$1/spt-libs/SOURCES" \
    && chmod -R a+rX /ms-playwright

COPY --chmod=0644 images/frontend/check.cjs ./

FROM with-libraries

LABEL org.opencontainers.image.description="SPT frontend image: Node 22, npm packages, Vite, Vitest, Playwright, Chromium and Firefox"

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu22.04-x64

COPY --from=browsers /ms-playwright/ /ms-playwright/
ARG SPT_VERSION=unknown
RUN --network=none spt-frontend-version --write "$SPT_VERSION" \
    && chmod a+r /opt/spt-frontend/version.json

# Start both browsers as the guides do: without a network and without root.
USER spt
RUN --network=none --mount=type=bind,from=browsers,source=/runner,target=/runner --mount=type=tmpfs,target=/tmp \
    cd /runner && HOME=/tmp node check.cjs
USER root
