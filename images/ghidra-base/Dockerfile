# syntax=docker/dockerfile:1
# images/ghidra-base/Dockerfile
# Shared Ghidra runtime base for exporter and analyst/MCP images.

ARG BASE_IMAGE=registry.internal/security-platform/spt-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT shared Ghidra base image"

USER root

ARG GHIDRA_VERSION=12.0.4
ARG GHIDRA_DATE=20260303
ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip
ARG GHIDRA_SHA256=c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120
ARG GHIDRATHON_VERSION=v4.0.0
ARG GHIDRATHON_URL=https://github.com/mandiant/Ghidrathon/releases/download/${GHIDRATHON_VERSION}/Ghidrathon-${GHIDRATHON_VERSION}.zip
ARG GHIDRATHON_SHA256=0aff06f88f04e55d90b0504577ed6a9712ff095cef5ad9c829f27fcb31399f56
ARG KAIJU_VERSION=260309
ARG KAIJU_URL=https://github.com/CERTCC/kaiju/releases/download/${KAIJU_VERSION}/ghidra_${GHIDRA_VERSION}_PUBLIC_20260309_kaiju.zip
ARG KAIJU_SHA256=f819a07559c87dae0cc48ddb5ed8aba75541055410a92c3f3054adb9276101ce
ARG BINDIFF_VERSION=8
ARG BINDIFF_URL=https://github.com/google/bindiff/releases/download/v${BINDIFF_VERSION}/bindiff_${BINDIFF_VERSION}_amd64.deb
ARG BINDIFF_SHA256=821990e3974a9df6733794370e485486ac276ba5d777a06b4ebe575f092f4dda
ARG BINEXPORT_VERSION=v12-20240417-ghidra_11.0.3
ARG BINEXPORT_URL=https://github.com/google/binexport/releases/download/${BINEXPORT_VERSION}/BinExport_Ghidra-Java.zip
ARG BINEXPORT_SHA256=b010285c23f350c4f1ff6a1ebb4d07a9af0e24b75a458ba1eee0d631e0c9327e
ARG RETSYNC_REF=60e7b0fd1bea7bad44da7688801b2bd12fb02040
ARG RETSYNC_URL=https://github.com/bootleg/ret-sync/archive/${RETSYNC_REF}.tar.gz
ARG RETSYNC_SHA256=fc0fcb5f1a66a640e8efb758a9735114b0b6436a70c0e80bfc5776fa7ec756fe
LABEL org.opencontainers.image.version="${GHIDRA_VERSION}"
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        fonts-roboto \
        libasound2t64 \
        libx11-6 \
        libxext6 \
        libxi6 \
        libxrender1 \
        libxtst6 \
        openjdk-21-jdk-headless \
        python3-dev \
        xdg-utils \
    && curl -fsSL "${GHIDRA_URL}" -o /tmp/ghidra.zip \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && rm /tmp/ghidra.zip \
    && ln -s "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra \
    && mkdir -p /opt/ghidra/Ghidra/Extensions /opt/ghidra-extension-bundles

ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
    SPT_GHIDRATHON_VERSION=${GHIDRATHON_VERSION} \
    SPT_KAIJU_VERSION=${KAIJU_VERSION} \
    SPT_BINDIFF_VERSION=${BINDIFF_VERSION} \
    SPT_BINEXPORT_VERSION=${BINEXPORT_VERSION} \
    SPT_RETSYNC_REF=${RETSYNC_REF}

RUN --mount=type=cache,target=/root/.cache/pip \
    mkdir -p /tmp/ghidrathon \
    && curl -fsSL "${GHIDRATHON_URL}" -o /tmp/ghidrathon.zip \
    && echo "${GHIDRATHON_SHA256}  /tmp/ghidrathon.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidrathon.zip -d /tmp/ghidrathon \
    && python3 -m pip install -r /tmp/ghidrathon/requirements.txt \
    && python3 /tmp/ghidrathon/ghidrathon_configure.py /opt/ghidra \
    && unzip -q "/tmp/ghidrathon/Ghidrathon-${GHIDRATHON_VERSION}.zip" -d /opt/ghidra/Ghidra/Extensions \
    && curl -fsSL "${KAIJU_URL}" -o /tmp/kaiju.zip \
    && echo "${KAIJU_SHA256}  /tmp/kaiju.zip" | sha256sum -c - \
    && unzip -q /tmp/kaiju.zip -d /opt/ghidra/Ghidra/Extensions \
    && curl -fsSL "${BINDIFF_URL}" -o /tmp/bindiff.deb \
    && echo "${BINDIFF_SHA256}  /tmp/bindiff.deb" | sha256sum -c - \
    && dpkg -x /tmp/bindiff.deb / \
    && ln -sf /opt/bindiff/bin/bindiff /usr/local/bin/bindiff \
    && curl -fsSL "${BINEXPORT_URL}" -o /tmp/binexport.zip \
    && echo "${BINEXPORT_SHA256}  /tmp/binexport.zip" | sha256sum -c - \
    && mkdir -p /opt/ghidra-extension-bundles/binexport \
    && unzip -q /tmp/binexport.zip -d /opt/ghidra-extension-bundles/binexport \
    && curl -fsSL "${RETSYNC_URL}" -o /tmp/ret-sync.tar.gz \
    && echo "${RETSYNC_SHA256}  /tmp/ret-sync.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/ret-sync.tar.gz -C /opt \
    && mv "/opt/ret-sync-${RETSYNC_REF}" /opt/ret-sync \
    && mkdir -p /opt/ghidra-extension-bundles/ret-sync \
    && cp /opt/ret-sync/ext_gdb/sync.py /opt/ghidra-extension-bundles/ret-sync/gdb-sync.py \
    && cp /opt/ret-sync/ext_ghidra/dist/ghidra_11.4.2_PUBLIC_20250929_retsync.zip /opt/ghidra-extension-bundles/ret-sync/ \
    && printf '%s\n' "${RETSYNC_REF}" > /opt/ret-sync/.spt-source-revision \
    && rm -rf /tmp/ghidrathon /tmp/ghidrathon.zip /tmp/kaiju.zip /tmp/bindiff.deb /tmp/binexport.zip /tmp/ret-sync.tar.gz \
    && chown -R spt:spt /opt/ghidra-extension-bundles /opt/ret-sync /opt/ghidra_${GHIDRA_VERSION}_PUBLIC

COPY images/ghidra-base/spt-ghidra-extensions.sh /usr/local/bin/spt-ghidra-extensions
RUN sed -i 's/\r$//' /usr/local/bin/spt-ghidra-extensions \
    && chmod +x /usr/local/bin/spt-ghidra-extensions

USER spt

ENV GHIDRA_HOME=/opt/ghidra \
    RETSYNC_HOME=/opt/ret-sync

CMD ["/opt/ghidra/support/analyzeHeadless"]
