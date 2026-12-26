# Linux x86-64 image to fuzz programs (libFuzzer, AFL++ v5.03c, triage-log, replay, fixtures).
# honggfuzz is deferred on Rocky 8.10; ENGINE_REGISTRY in commands/qa_tools.py preserves room for expansion.
# Build with the repository root as context.
# Needs BuildKit (Docker 23 or later) or podman build.
# The main RUN sets pipefail itself: Podman ignores SHELL when it writes OCI images (its default).

# The site's dnf repository files, given with --build-context site-repos=DIR. Empty by default: dnf then uses the
# repository files of the base. They are mounted only while dnf runs, so they never become part of the image.
FROM scratch AS site-repos

# The AFL++ source archive, given with --build-context aflpp-source=DIR as DIR/aflpp.tar.gz. Empty by default: the
# build then downloads it from GitHub. Its SHA-256 is checked either way. The build image (native-rocky8) compiles
# fuzz targets with the same release, so change AFLPP_COMMIT and AFLPP_SHA256 in both recipes together.
FROM scratch AS aflpp-source

# Application files, with modes normalized once (minimal Rocky 8.10 omits findutils).
FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732 AS app
COPY common/emit-artifact-manifest.py common/result_screen.py common/terminal_ui.py /opt/spt/common/
COPY commands/answer.py commands/changed_lines.py commands/cores.py commands/crash_report.py commands/engine_options.py commands/finding_report.py commands/finding_store.py commands/finding_store.sql commands/fuzz_cores.py commands/fuzz_package.py commands/live_screen.py commands/qa_native.py commands/qa_result.py commands/qa_tools.py commands/replay_command.py commands/spt_settings.py /opt/spt/commands/
COPY commands/file_jobs/workers/result-normalizers.py /opt/spt/commands/file_jobs/workers/
COPY examples/qa/native/ /opt/spt/examples/qa/native/
RUN /usr/libexec/platform-python -c 'import os, pathlib; r = pathlib.Path("/opt/spt"); os.chmod(r, 0o755); [os.chmod(p, 0o755 if p.is_dir() else 0o644) for p in r.rglob("*") if not p.is_symlink()]'

FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732

LABEL org.opencontainers.image.description="SPT Rocky Linux 8.10 QA native image (libFuzzer, AFL++, triage, replay, fixtures)"

ARG AFLPP_COMMIT=dbaf11913c1b2702dee5b4d3dcfffd52f1defe50
ARG AFLPP_SHA256=d5f4f72c830526654bebbc637f6164a93c22d7309ce8ba73979abadc42ce5974

# The connected builder installs signed Rocky 8.10 RPMs and builds pinned AFL++ v5.03c (source-only LLVM mode).
# The pinned base carries the packages of its release. Upgrade them first, in this layer, so that the image gets
# Rocky's current fixes and qa-native-rpms.txt lists what is really installed.
# With site repository files, dnf reads only those, keeps its cache and logs in memory, and checks every signature.
# An error in listing them stops the build. qa-native-repos.txt names the repositories enabled for dnf, with their
# URLs but without user names, passwords, queries or fragments. The URL paths stay.
# llvm-devel is needed only to build AFL++: removing it in the same RUN also removes the packages it pulled in
# (llvm-static, llvm-test, llvm-googletest, libzstd-devel, cmake-filesystem), so they never reach a layer.
# Every run-time tool is installed explicitly, so dnf does not remove it with them.
# gdb is gcc-toolset-16's gdb 17. It installs under /opt/rh, off PATH, so it is linked into /usr/local/bin.
# Rocky's own gdb 8.2 is not installed.
# The GCC plugin (afl-gcc-fast) is built with GCC 8.5. AFL++ 5.03c's coroutine check reads a field that
# only exists from GCC 10, and GCC 8 has no coroutines, so the check is replaced with false.
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    --mount=type=tmpfs,target=/run/site-dnf \
    --mount=type=bind,from=aflpp-source,target=/run/aflpp-source \
    set -euo pipefail \
    && set -- --enablerepo=powertools \
    && found=$(ls -A /run/site-repos) \
    && if [ -n "$found" ]; then \
        ls /run/site-repos/*.repo > /dev/null \
        && set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \
            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log; \
    fi \
    && dnf -y "$@" --setopt=install_weak_deps=False upgrade \
    && dnf -y "$@" --setopt=install_weak_deps=False install \
        binutils \
        clang \
        compiler-rt \
        curl \
        elfutils \
        file \
        gcc \
        gcc-c++ \
        gcc-plugin-devel \
        gcc-toolset-16-gdb \
        gzip \
        libasan \
        libubsan \
        lld \
        llvm \
        llvm-devel \
        make \
        python3.12 \
        shadow-utils \
        strace \
        tar \
        valgrind \
    && ln -s /opt/rh/gcc-toolset-16/root/usr/bin/gdb /usr/local/bin/gdb \
    && mkdir -p /opt/spt \
    && dnf -q "$@" repolist --enabled -v \
        | awk '$1 == "Repo-id" { id = $3 } $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 } \
            END { for (id in url) { u = url[id]; sub(/,$/, "", u); sub(/[?#].*/, "", u); i = index(u, "://"); \
                if (i) { rest = substr(u, i + 3); sub(/^[^\/]*@/, "", rest); u = substr(u, 1, i + 2) rest } \
                print id, u } }' \
        | LC_ALL=C sort > /opt/spt/qa-native-repos.txt \
    && test -s /opt/spt/qa-native-repos.txt \
    && dnf clean all \
    && found=$(ls -A /run/aflpp-source) \
    && if [ -n "$found" ]; then \
        cp /run/aflpp-source/aflpp.tar.gz /tmp/aflpp.tar.gz; \
    else \
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 2 --max-time 120 \
            -o /tmp/aflpp.tar.gz \
            "https://github.com/AFLplusplus/AFLplusplus/archive/${AFLPP_COMMIT}.tar.gz"; \
    fi \
    && printf '%s  %s\n' "${AFLPP_SHA256}" /tmp/aflpp.tar.gz | sha256sum --check - \
    && mkdir -p /tmp/aflpp \
    && tar -xzf /tmp/aflpp.tar.gz -C /tmp/aflpp --strip-components=1 \
    && sed -i 's/fn->coroutine_component/false/' /tmp/aflpp/instrumentation/afl-gcc-pass.so.cc \
    && grep -q 'if (false)' /tmp/aflpp/instrumentation/afl-gcc-pass.so.cc \
    && CC=clang CXX=clang++ LLVM_CONFIG=llvm-config NO_NYX=1 make -C /tmp/aflpp -j"$(nproc)" source-only \
    && make -C /tmp/aflpp -f GNUmakefile.gcc_plugin CC=gcc CXX=g++ \
    && make -C /tmp/aflpp PREFIX=/usr/local install \
    && rm -rf /tmp/aflpp /tmp/aflpp.tar.gz \
    && dnf -y "$@" --disablerepo='*' remove llvm-devel \
    && dnf clean all \
    && afl-fuzz --version > /opt/spt/afl-version.txt \
    && mkdir /opt/spt/afl \
    && printf '%s\n' "${AFLPP_COMMIT}" > /opt/spt/afl/commit.txt \
    && groupadd --gid 1001 spt \
    && useradd --uid 1001 --gid spt --no-create-home --home-dir /tmp/spt spt \
    && rpm -qa > /opt/spt/qa-native-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/qa-native-rpms.txt /opt/spt/qa-native-rpms.txt \
    && chmod 0755 /opt/spt /opt/spt/afl \
    && chmod 0644 /opt/spt/afl/commit.txt /opt/spt/afl-version.txt /opt/spt/qa-native-rpms.txt /opt/spt/qa-native-repos.txt

COPY --from=app /opt/spt/ /opt/spt/
# The library that ends a target when it asks for too much memory at once (qa-native fuzz --max-allocation-mb).
# Without symbols (-s), a stack names the library itself. crash_report.py knows it by its name.
RUN --mount=type=bind,source=images/qa-native/malloc-limit.c,target=/tmp/malloc-limit.c \
    mkdir -m 0755 /opt/spt/lib \
    && gcc -O2 -Wall -Wextra -Werror -shared -fPIC -s -o /opt/spt/lib/spt-malloc-limit.so /tmp/malloc-limit.c -ldl \
    && chmod 0755 /opt/spt/lib/spt-malloc-limit.so

WORKDIR /opt/spt
ENV HOME=/tmp/spt \
    AFL_SKIP_CPUFREQ=1 \
    AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
    AFL_NO_AFFINITY=1 \
    AFL_NO_UI=1
USER 1001:1001
ENTRYPOINT ["/usr/bin/python3.12", "-I", "-B", "/opt/spt/commands/qa_native.py"]
CMD ["--help"]
