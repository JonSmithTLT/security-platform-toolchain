# Build only through commands.ghidra_reader.build with the reviewed, isolated context.
ARG READER_BASE
FROM scratch AS inputs
COPY assets/ /assets/
COPY app/commands/ghidra_reader/profile.py app/commands/ghidra_reader/install.py /app/commands/ghidra_reader/
COPY app/catalog/ /app/catalog/
COPY app/requirements/ /app/requirements/

FROM ${READER_BASE}

ARG PROFILE_SHA256
LABEL org.opencontainers.image.description="SPT headless reader candidate for saved Ghidra programs" \
      org.security-platform-toolchain.reader.profile-sha256="${PROFILE_SHA256}"

ENV JAVA_HOME=/opt/jdk \
    GHIDRA_HOME=/opt/ghidra \
    PATH=/opt/reader/bin:/opt/jdk/bin:${PATH} \
    PYTHONNOUSERSITE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The archives and wheels are mounted for setup only. No package indexes at build time.
RUN --mount=type=bind,from=inputs,source=/,target=/stage,ro \
    cd /stage/app \
    && PY=$(command -v python3.11 || command -v python3) \
    && "$PY" -B -m commands.ghidra_reader.install "$PROFILE_SHA256" \
    && (getent group spt >/dev/null || groupadd --gid 1001 spt) \
    && (id -u spt >/dev/null 2>&1 || useradd --uid 1001 --gid 1001 --no-create-home --home-dir /tmp/spt spt)

WORKDIR /opt/spt
COPY app/ /opt/spt/
RUN /opt/reader/bin/python -B -c 'from commands.ghidra_reader import runtime; runtime.compile_finder()'
ENV HOME=/tmp/spt
USER 1001:1001
ENTRYPOINT ["/opt/reader/bin/python", "-m", "commands.ghidra_reader"]
CMD ["--help"]
