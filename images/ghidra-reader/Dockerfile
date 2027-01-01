# Build only through commands.ghidra_reader.build with the reviewed, isolated context.
ARG READER_BASE
FROM scratch AS inputs
COPY assets/ /assets/
COPY app/commands/ghidra_reader/profile.py app/commands/ghidra_reader/install.py /app/commands/ghidra_reader/
COPY app/catalog/ /app/catalog/
COPY app/requirements/ /app/requirements/

FROM ${READER_BASE}
USER root
# Java takes the name of the user from here, and Ghidra opens a project only for the name that made it. So this image doesn't get
# the name that the base has for an unknown user: projects from before would no longer open.
RUN sed -i -E 's/^((passwd|group):.*) spt$/\1/' /etc/nsswitch.conf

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
    && python3.12 -B -m commands.ghidra_reader.install "$PROFILE_SHA256"

WORKDIR /opt/spt
COPY app/ /opt/spt/
RUN /opt/reader/bin/python -B -c 'from commands.ghidra_reader import runtime; runtime.make_classes()'
# Not part of the fingerprint: the same sources can belong to a candidate and to the release after it.
ARG SPT_VERSION=
RUN printf '%s\n' "$SPT_VERSION" > /opt/spt/spt-version && chmod 644 /opt/spt/spt-version
ENV HOME=/tmp/spt
USER 1001:1001
ENTRYPOINT ["/opt/reader/bin/python", "-m", "commands.ghidra_reader"]
CMD ["--help"]
