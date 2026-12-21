# The same project on top of native-rocky8, made like examples/native-project-image and run in build mode, see
# docs/tasks/native-build.md. It adds only what this project needs, at the same paths as docker/old. Builds run as
# the calling user. The preset runner copies native-rpms.txt into its evidence, so it lists the added packages too.
# Build with examples/sample-multimodule-project/docker as context.
#   NATIVE_IMAGE   a native-rocky8 image with build mode
ARG NATIVE_IMAGE
FROM ${NATIVE_IMAGE} AS parts
USER 0:0
COPY thirdparty.sh /tmp/
RUN bash /tmp/thirdparty.sh
COPY requirements.txt /tmp/
RUN python3.11 -m venv /opt/project/tools \
    && /opt/project/tools/bin/pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: \
        --no-deps --require-hashes -r /tmp/requirements.txt

FROM ${NATIVE_IMAGE}
USER 0:0
# CMock 2.7.0 needs Ruby 3.0 or later. Rocky 8 installs 2.5 unless another stream is enabled.
RUN dnf -y module enable ruby:3.3 \
    && dnf -y --setopt=install_weak_deps=False install \
        ruby \
        rubygem-psych \
    && dnf clean all \
    && rpm -qa > /opt/spt/native-rpms.txt \
    && LC_ALL=C sort -o /opt/spt/native-rpms.txt /opt/spt/native-rpms.txt \
    && ln -s /opt/project/tools/bin/invoke /usr/local/bin/invoke
COPY --from=parts /opt/thirdparty /opt/thirdparty
COPY --from=parts /opt/project /opt/project
USER 1001:1001
