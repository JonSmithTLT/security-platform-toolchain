# Models today's practice: everything in one project image, running as root.
# Build with examples/sample-multimodule-project/docker as context.
FROM docker.io/library/rockylinux:8.10@sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732 AS tools
COPY requirements.txt /opt/thirdparty/
# CMock 2.7.0 needs Ruby 3.0 or later. Rocky 8 installs 2.5 unless another stream is enabled. The upgrade gives the
# same glibc and binutils as native-rocky8, which upgrades too. Without it the programs differ, the libraries do not.
RUN dnf -y module enable ruby:3.3 \
    && dnf -y --enablerepo=powertools --setopt=install_weak_deps=False upgrade \
    && dnf -y --enablerepo=powertools --setopt=install_weak_deps=False install \
        cmake \
        gcc \
        gcc-c++ \
        make \
        ninja-build \
        python3.11-pip \
        ruby \
        rubygem-psych \
        valgrind \
    && dnf clean all \
    && python3.11 -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: \
        --no-deps --require-hashes -r /opt/thirdparty/requirements.txt

FROM tools AS thirdparty
COPY thirdparty.sh /tmp/
RUN bash /tmp/thirdparty.sh

FROM tools
COPY --from=thirdparty /opt/thirdparty /opt/thirdparty
