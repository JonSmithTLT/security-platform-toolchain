# images/frontend-browser/Dockerfile
# Chromium and Firefox for Playwright, on Rocky Linux 8.10, for offline checks of a built UI.
# The browsers match the Playwright version in requirements/frontend/package-lock.json. Its runner is in the image too, for
# a project that brings none, and so is Vite, which serves the built page.

# Playwright publishes no build for Rocky Linux 8. Its Ubuntu 22.04 Chromium runs with Rocky's libraries. Its Firefox
# also needs a newer libstdc++, which is added below for Firefox only. Its WebKit needs a newer glibc, so it is absent.
# Linux x86-64 only. Build with the repository root as context, connected. Needs BuildKit (Docker 23 or later) or podman build.

# Node and npm come from this image, which frontend-node-toolchain starts from too: images/tools-base/Dockerfile.node.
ARG NODE_IMAGE=registry.internal/security-platform/spt-node:latest

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

FROM ${NODE_IMAGE} AS runtime

# frontend-browser-rpms.txt lists what is really installed.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
    spt-packages install frontend-browser \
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

COPY --chmod=0644 images/frontend-browser/check.cjs ./
COPY common/frontend/ /programs/
RUN node /programs/pick-tools.cjs package-lock.json /runner/node_modules /tools

FROM runtime

LABEL org.opencontainers.image.description="SPT Chromium and Firefox for Playwright, on Rocky Linux 8"

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu22.04-x64

COPY --from=browsers /ms-playwright/ /ms-playwright/
COPY --from=browsers /tools/ /node_modules/
COPY --chmod=0755 common/frontend/ /opt/spt-frontend/programs/
COPY --chmod=0644 requirements/frontend/package-lock.json requirements/frontend/package-lock-1.0.json /opt/spt-frontend/package/
ARG SPT_VERSION=unknown
RUN --network=none cd /opt/spt-frontend \
    && for name in vite vitest playwright; do ln -s /opt/spt-frontend/programs/launch.sh "/usr/local/bin/$name"; done \
    && ln -s /opt/spt-frontend/programs/npm.cjs /usr/local/bin/npm \
    && ln -s /opt/spt-frontend/programs/version.cjs /usr/local/bin/spt-frontend-version \
    && node programs/npm-lists.cjs lists.json package/package-lock.json package/package-lock-1.0.json \
    && spt-frontend-version --write frontend-browser "$SPT_VERSION" \
    && chmod -R a+rX,go-w /node_modules /opt/spt-frontend

USER spt

# Start both browsers as the image runs them: without a network and without root.
RUN --network=none --mount=type=bind,from=browsers,source=/runner,target=/runner --mount=type=tmpfs,target=/tmp \
    cd /runner && HOME=/tmp node check.cjs

WORKDIR /workspace

CMD ["/opt/spt-frontend/programs/start.sh"]
