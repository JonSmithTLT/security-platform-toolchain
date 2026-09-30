# syntax=docker/dockerfile:1
# images/crash-triage/Dockerfile
# Automated crash evidence improvement and sanitizer log triage.

ARG BASE_IMAGE=registry.internal/security-platform/spt-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT crash triage image"

USER root

ARG CASR_VERSION=2.13.0
ARG CASR_SHA256=ab608657b9cf3bf800f299b413f0e2e17f8a6f46d625708e95edb109e3cbe02d
ARG CASR_URL=https://github.com/ispras/casr/releases/download/v${CASR_VERSION}/casr-x86_64-unknown-linux-gnu.tar.xz
ARG PWNDBG_VERSION=2026.02.18
ARG PWNDBG_SHA256=eeb93972d7910bf8233abf296b00577efb7137d94655502985566a328e5cecce
ARG PWNDBG_URL=https://github.com/pwndbg/pwndbg/releases/download/${PWNDBG_VERSION}/pwndbg_${PWNDBG_VERSION}_x86_64-portable.tar.xz
ARG GEF_VERSION=2026.01
ARG GEF_SHA256=04cdfe961f1e9151933d32cf6b548d9e6a76a1aef8b27c020c575b8d4264ed20
ARG GEF_URL=https://raw.githubusercontent.com/hugsy/gef/${GEF_VERSION}/gef.py

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        elfutils \
        file \
        gdb-multiarch \
        lsb-release \
        lldb \
        llvm \
        rr \
        strace \
        xz-utils \
    && (apt-get install -y --no-install-recommends ltrace || true)

RUN curl -fsSL "${CASR_URL}" -o /tmp/casr.tar.xz \
    && printf '%s  %s\n' "${CASR_SHA256}" /tmp/casr.tar.xz | sha256sum -c - \
    && mkdir -p /opt/casr \
    && tar -xJf /tmp/casr.tar.xz -C /opt/casr --strip-components=1 \
    && find /opt/casr -maxdepth 1 -type f -name 'casr-*' -exec install -m 0755 {} /usr/local/bin/ \; \
    && install -m 0755 /opt/casr/casr-cli /usr/local/bin/casr-cli \
    && rm -f /tmp/casr.tar.xz \
    && casr-cli --version

RUN curl -fsSL "${PWNDBG_URL}" -o /tmp/pwndbg.tar.xz \
    && printf '%s  %s\n' "${PWNDBG_SHA256}" /tmp/pwndbg.tar.xz | sha256sum -c - \
    && tar -xJf /tmp/pwndbg.tar.xz -C /opt \
    && ln -sf /opt/pwndbg/bin/pwndbg /usr/local/bin/pwndbg \
    && rm -f /tmp/pwndbg.tar.xz \
    && /opt/pwndbg/bin/pwndbg --version | head -n 1

RUN curl -fsSL "${GEF_URL}" -o /opt/gef.py \
    && printf '%s  %s\n' "${GEF_SHA256}" /opt/gef.py | sha256sum -c -

COPY images/crash-triage/run-crash-triage.sh /usr/local/bin/run-crash-triage
COPY images/crash-triage/triage-crash.sh /usr/local/bin/triage-crash
COPY images/crash-triage/symbolize-stack.sh /usr/local/bin/symbolize-stack
COPY images/crash-triage/parse-asan.sh /usr/local/bin/parse-asan
COPY images/crash-triage/parse-ubsan.sh /usr/local/bin/parse-ubsan
COPY images/crash-triage/parse-tsan.sh /usr/local/bin/parse-tsan
COPY images/crash-triage/parse-msan.sh /usr/local/bin/parse-msan
COPY images/crash-triage/parse-valgrind.sh /usr/local/bin/parse-valgrind
COPY images/crash-triage/hash-crash.sh /usr/local/bin/hash-crash
COPY images/crash-triage/reproduce-crash.sh /usr/local/bin/reproduce-crash
COPY images/crash-triage/emit-triage-report.sh /usr/local/bin/emit-triage-report
COPY images/crash-triage/spt-gdb.sh /usr/local/bin/spt-gdb

RUN sed -i 's/\r$//' /usr/local/bin/run-crash-triage /usr/local/bin/triage-crash /usr/local/bin/symbolize-stack /usr/local/bin/parse-asan /usr/local/bin/parse-ubsan /usr/local/bin/parse-tsan /usr/local/bin/parse-msan /usr/local/bin/parse-valgrind /usr/local/bin/hash-crash /usr/local/bin/reproduce-crash /usr/local/bin/emit-triage-report /usr/local/bin/spt-gdb \
    && chmod +x /usr/local/bin/run-crash-triage /usr/local/bin/triage-crash /usr/local/bin/symbolize-stack /usr/local/bin/parse-asan /usr/local/bin/parse-ubsan /usr/local/bin/parse-tsan /usr/local/bin/parse-msan /usr/local/bin/parse-valgrind /usr/local/bin/hash-crash /usr/local/bin/reproduce-crash /usr/local/bin/emit-triage-report /usr/local/bin/spt-gdb

USER spt

ENV CRASH_LOG=/workspace/asan.log \
    CRASH_INPUT=/workspace/crash \
    CRASH_BINARY=/workspace/target \
    REPRO_COMMAND="" \
    GDB_UI=none \
    ARTIFACTS_DIR=/artifacts

CMD ["run-crash-triage"]
