# A team's own build image on top of native-rocky8. Packages, tools and static libraries are installed here, once,
# as root. Every build then runs as the calling user: docker run ... IMAGE build -- ./build.sh
# Build it with this directory as context, see docs/tasks/native-build.md. Replace the sample parts with your own.
#   NATIVE_IMAGE   the native-rocky8 image. Pin its digest when it comes from a registry.
#   VENDOR_SHA256  the reviewed SHA-256 of vendor/lib/libvendorsum.a. Write it here instead of passing it.
# Without internet, see docs/tasks/offline-image-maintenance.md: add --build-context site-repos=DIR for the site's dnf
# repository files and --build-context wheels=DIR for a directory of wheels. Neither directory is copied into the
# image, but dnf keeps each public signing key that it imports in the rpm database, as a gpg-pubkey package.
ARG NATIVE_IMAGE

# Empty unless the build is given those contexts. Then dnf reads only the site's files, and pip only the wheels.
FROM scratch AS site-repos
FROM scratch AS wheels

# Build and check the parts in a stage of their own, so that sources and caches stay out of the final image.
FROM ${NATIVE_IMAGE} AS parts
ARG VENDOR_SHA256
USER 0:0

# Static library, route (a), preferred: compile the source with each compiler that the project uses. Each preset
# installs into its own prefix, /opt/project/<preset>.
COPY library/ /src/library/
WORKDIR /src/library
RUN for preset in gcc8 gcc16 gcc16-asan; do \
        cmake --preset "$preset" && cmake --build --preset "$preset" --target install || exit 1; \
    done

# Static library, route (b): a prebuilt file. A wrong checksum stops the image build.
COPY vendor/ /src/vendor/
WORKDIR /src/vendor
RUN echo "${VENDOR_SHA256}  lib/libvendorsum.a" | sha256sum --check --strict - \
    && install -D -m 0644 lib/libvendorsum.a /opt/project/vendor/lib/libvendorsum.a \
    && install -D -m 0644 include/vendorsum.h /opt/project/vendor/include/vendorsum.h

# Python tools. The image has no pip module, but python3.11 -m venv installs pip into the environment.
COPY tools.txt /src/tools.txt
RUN --mount=type=bind,from=wheels,target=/run/wheels \
    found=$(ls -A /run/wheels) \
    && if [ -n "$found" ]; then set -- --no-index --find-links /run/wheels; fi \
    && python3.11 -m venv /opt/project/tools \
    && /opt/project/tools/bin/pip install --no-cache-dir --disable-pip-version-check "$@" \
        --require-hashes --only-binary=:all: -r /src/tools.txt

FROM ${NATIVE_IMAGE}
USER 0:0
# Packages that the build scripts call. The base image has neither git nor find, for example. Many -devel and -static
# packages are in PowerTools, which Rocky leaves disabled. The preset runner copies native-rpms.txt into its evidence,
# so the list must include what is added here. With site repository files, dnf reads only those and checks every
# signature. Pin a version as name-version-release, for example unzip-6.0-47.el8_10 (name-version takes its newest
# release). /opt/spt/native-repos.txt stays as native-rocky8 wrote it.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    set -- --enablerepo=powertools \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        findutils \
        git-core \
    && dnf clean all \
    && rpm -qa > /opt/spt/native-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/native-rpms.txt /opt/spt/native-rpms.txt \
    && ln -s /opt/project/tools/bin/invoke /usr/local/bin/invoke
COPY --from=parts /opt/project/ /opt/project/
# Never leave root as the default user. The entrypoint, with its build mode, comes from native-rocky8.
USER 1001:1001
