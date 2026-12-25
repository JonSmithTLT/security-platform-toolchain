# Linux x86-64 image to build and check C and C++ (presets, source analysis, coverage, fixture packaging).
# Build with the repository root as context. Needs BuildKit (Docker 23 or later) or podman build.
# Without internet: docs/tasks/offline-image-maintenance.md.

# The Rocky base. A copy in another registry has a digest of its own: pin that one.
ARG ROCKY_IMAGE=docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

# The AFL++ source archive, given with --build-context aflpp-source=DIR as DIR/aflpp.tar.gz. Empty by default: the
# build then downloads it from GitHub. Its SHA-256 is checked either way. qa-native uses the same release and file.
FROM scratch AS aflpp-source

# Application files. Build contexts can carry private file modes. A mapped caller can have any UID.
# Copying and normalizing them in their own stage leaves one small layer, and one commit, in the image.
FROM ${ROCKY_IMAGE} AS app
ARG ROCKY_IMAGE
COPY common/emit-artifact-manifest.py /opt/spt/common/
COPY commands/compile_db.py commands/cores.py commands/fuzz_package.py commands/native_ci.py commands/native_tools.py commands/spt_settings.py /opt/spt/commands/
COPY images/native-rocky8/templates/ /opt/spt/harness-templates/
RUN chmod 0755 /opt/spt /opt/spt/common /opt/spt/commands /opt/spt/harness-templates \
    && chmod 0644 /opt/spt/common/emit-artifact-manifest.py \
        /opt/spt/commands/cores.py \
        /opt/spt/commands/native_ci.py \
        /opt/spt/commands/native_tools.py \
        /opt/spt/commands/spt_settings.py \
    && chmod 0755 /opt/spt/commands/compile_db.py /opt/spt/commands/fuzz_package.py \
    && /usr/libexec/platform-python -c 'import os, pathlib; r = pathlib.Path("/opt/spt/harness-templates"); [os.chmod(p, 0o755 if (p.is_dir() or p.suffix == ".sh") else 0o644) for p in r.rglob("*") if not p.is_symlink()]' \
    && printf '%s\n' "$ROCKY_IMAGE" > /opt/spt/native-base.txt \
    && chmod 0644 /opt/spt/native-base.txt

FROM ${ROCKY_IMAGE} AS native

# The connected builder selects signed Rocky RPMs (BaseOS, AppStream, PowerTools).
# Keep the resolved inventory with the image so recipients can compare two builds offline.
# gcc-toolset-16 installs beside the default GCC 8.5 and stays off PATH: a project opts in from its CMake
# preset. Clang's sanitizers need llvm-symbolizer to name source lines. Only that tool is kept from llvm: with
# the whole package, CMake switches existing Clang projects to llvm-ar and reports LTO support.
# clang brings gcc-toolset-15 and keeps using its headers, whatever other toolsets are installed.
# The pinned base carries the packages of its release. Upgrade them first, in this layer, so that the image gets
# Rocky's current fixes and native-rpms.txt lists what is really installed.
# With site repository files, dnf reads only those, keeps its cache and logs in memory, and checks every signature.
# An error in listing them stops the build. native-repos.txt names the repositories enabled for dnf, with their URLs
# but without user names, passwords, queries or fragments. The URL paths stay.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    set -- --enablerepo=powertools \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False upgrade \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        clang \
        clang-tools-extra \
        cmake \
        compiler-rt \
        cppcheck \
        file \
        findutils \
        gcc \
        gcc-c++ \
        gcc-toolset-16-binutils \
        gcc-toolset-16-gcc \
        gcc-toolset-16-gcc-c++ \
        gcc-toolset-16-libasan-devel \
        gcc-toolset-16-liblsan-devel \
        gcc-toolset-16-libtsan-devel \
        gcc-toolset-16-libubsan-devel \
        gzip \
        libasan \
        liblsan \
        libtsan \
        libubsan \
        lld \
        llvm \
        ninja-build \
        python3.12 \
        shadow-utils \
        tar \
        valgrind \
        which \
    && cp -L /usr/bin/llvm-symbolizer /usr/local/bin/llvm-symbolizer \
    && rpm -e llvm \
    && mkdir -p /opt/spt \
    && dnf -q "$@" repolist --enabled -v \
        | awk '$1 == "Repo-id" { id = $3 } $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 } \
            END { for (id in url) { u = url[id]; sub(/,$/, "", u); sub(/[?#].*/, "", u); i = index(u, "://"); \
                if (i) { rest = substr(u, i + 3); sub(/^[^\/]*@/, "", rest); u = substr(u, 1, i + 2) rest } \
                print id, u } }' \
        | LC_ALL=C sort > /opt/spt/native-repos.txt \
    && test -s /opt/spt/native-repos.txt \
    && dnf clean all \
    && groupadd --gid 1001 spt \
    && useradd --uid 1001 --gid spt --no-create-home --home-dir /tmp/spt spt \
    && rpm -qa > /opt/spt/native-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/native-rpms.txt /opt/spt/native-rpms.txt \
    && chmod 0755 /opt/spt \
    && chmod 0644 /opt/spt/native-rpms.txt /opt/spt/native-repos.txt

# AFL++'s GCC plugin, its runtime and its compiler wrapper, once for each GCC of this image. No fuzzer is installed:
# campaigns run in qa-native. A GCC plugin works only with the exact GCC that it was built for, so this stage starts
# from the image itself. Only the finished files leave it, not the packages that it adds.
# AFL++ 5.03c's coroutine check reads a field that GCC has only from version 10. GCC 8 has no coroutines, so for GCC 8
# the check is replaced with false. Each make run ends with AFL++'s own test of the plugin.
FROM native AS afl
ARG AFLPP_COMMIT=dbaf11913c1b2702dee5b4d3dcfffd52f1defe50
ARG AFLPP_SHA256=d5f4f72c830526654bebbc637f6164a93c22d7309ce8ba73979abadc42ce5974
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    --mount=type=bind,from=aflpp-source,target=/run/aflpp-source \
    set -- --enablerepo=powertools \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        gcc-plugin-devel \
        gcc-toolset-16-gcc-plugin-devel \
        make \
    && if rpm -q gcc gcc-toolset-16-gcc | grep -vxFf /opt/spt/native-rpms.txt; then \
        echo "The repositories have a newer GCC than the cached first stage. Build again with --no-cache" >&2; \
        exit 1; \
    fi \
    && found=$(ls -A /run/aflpp-source) \
    && if [ -n "$found" ]; then \
        cp /run/aflpp-source/aflpp.tar.gz /tmp/aflpp.tar.gz; \
    else \
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 2 --max-time 120 -o /tmp/aflpp.tar.gz \
            "https://github.com/AFLplusplus/AFLplusplus/archive/${AFLPP_COMMIT}.tar.gz"; \
    fi \
    && printf '%s  %s\n' "${AFLPP_SHA256}" /tmp/aflpp.tar.gz | sha256sum --check - \
    && for version in 8 16; do \
        prefix=/opt/spt/afl/gcc$version \
        && source=/tmp/aflpp-$version \
        && if [ "$version" = 16 ]; then PATH=/opt/rh/gcc-toolset-16/root/usr/bin:$PATH; fi \
        && mkdir -p "$source" "$prefix/bin" "$prefix/lib/afl" \
        && tar -xzf /tmp/aflpp.tar.gz -C "$source" --strip-components=1 \
        && if [ "$version" = 8 ]; then \
            sed -i 's/fn->coroutine_component/false/' "$source/instrumentation/afl-gcc-pass.so.cc" \
            && grep -q 'if (false)' "$source/instrumentation/afl-gcc-pass.so.cc"; \
        fi \
        && make -C "$source" CC=gcc CXX=g++ afl-showmap \
        && make -C "$source" -f GNUmakefile.llvm LLVM_CONFIG=false PREFIX="$prefix" afl-cc \
        && make -C "$source" -f GNUmakefile.gcc_plugin CC=gcc CXX=g++ PREFIX="$prefix" \
        && make -C "$source/utils/aflpp_driver" CC=gcc LLVM_CONFIG=false libAFLDriver.a \
        && strip --strip-debug "$source/libAFLDriver.a" \
        && cp "$source"/afl-gcc-*pass.so "$source"/afl-compiler-rt.o "$source"/afl-compiler-rt-64.o \
            "$source/libAFLDriver.a" "$source/dynamic_list.txt" "$prefix/lib/afl/" \
        && cp "$source/afl-cc" "$prefix/lib/afl/afl-gcc-fast" \
        && ln -s afl-gcc-fast "$prefix/lib/afl/afl-g++-fast" \
        || exit 1; \
    done \
    && printf '%s\n' "$AFLPP_COMMIT" > /opt/spt/afl/commit.txt
COPY images/native-rocky8/afl-gcc-fast.sh /tmp/afl-gcc-fast.sh
RUN for bin in /opt/spt/afl/gcc8/bin /opt/spt/afl/gcc16/bin /opt/spt/afl/bin; do \
        mkdir -p "$bin" \
        && cp /tmp/afl-gcc-fast.sh "$bin/afl-gcc-fast" \
        && cp /tmp/afl-gcc-fast.sh "$bin/afl-g++-fast" \
        || exit 1; \
    done \
    && chmod -R u=rwX,go=rX /opt/spt/afl \
    && chmod 0755 /opt/spt/afl/*/bin/* /opt/spt/afl/bin/*

# The library that record-compile-commands loads into a build.
FROM native AS recorder
COPY images/native-rocky8/record-compile.c /tmp/record-compile.c
RUN mkdir -p /opt/spt/lib \
    && gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o /opt/spt/lib/record-compile.so /tmp/record-compile.c \
    && chmod 0755 /opt/spt/lib /opt/spt/lib/record-compile.so

FROM native

LABEL org.opencontainers.image.description="Build, analyze, measure coverage, and package fixtures on Rocky Linux 8"

COPY --from=afl /opt/spt/afl/ /opt/spt/afl/
RUN ln -s /opt/spt/afl/bin/afl-gcc-fast /opt/spt/afl/bin/afl-g++-fast /usr/local/bin/ \
    && ln -s /opt/spt/commands/fuzz_package.py /usr/local/bin/spt-fuzz-package \
    && ln -s /opt/spt/commands/compile_db.py /usr/local/bin/record-compile-commands
COPY --from=recorder /opt/spt/lib/ /opt/spt/lib/
COPY --from=app /opt/spt/ /opt/spt/

WORKDIR /opt/spt
ENV HOME=/tmp/spt
# Docker's --init reads this. Stop signals then also reach the program that a build script is waiting for. Without
# it, bash runs its trap only after that program ends, and goes on with the script after Ctrl-C.
ENV TINI_KILL_PROCESS_GROUP=1
USER 1001:1001
ENTRYPOINT ["/usr/bin/python3.12", "-I", "-B", "/opt/spt/commands/native_ci.py"]
CMD ["--help"]
