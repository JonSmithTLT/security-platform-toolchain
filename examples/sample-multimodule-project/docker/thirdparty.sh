#!/usr/bin/env bash
# Fetch the pinned third-party sources at image build and store them below /opt/thirdparty.
set -euo pipefail

unpack() { # URL SHA256 FOLDER
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 2 --output /tmp/source.tar.gz "$1"
    sha256sum --check --status <<< "$2  /tmp/source.tar.gz"
    mkdir -p "$3"
    tar -xzf /tmp/source.tar.gz -C "$3" --strip-components=1
}

# SHA-256 as published on zlib.net. Its configure adds -fPIC by itself.
unpack https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz \
    02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584 /tmp/zlib
cd /tmp/zlib
./configure --static --prefix=/opt/thirdparty/zlib
make -j2 install

# CMock v2.7.0, with Unity v2.7.0 and the CException commit that this CMock release names as its submodules.
cmock=/opt/thirdparty/cmock
unpack https://github.com/ThrowTheSwitch/CMock/archive/refs/tags/v2.7.0.tar.gz \
    d96282cf0286682f7628afc31cf2e3ed6ecb66944d63e098824d98196904f04c $cmock
unpack https://github.com/ThrowTheSwitch/Unity/archive/b6763fbd9cedfacaa89e2ad9fd00d615a234e355.tar.gz \
    50edf40d4c433cfb7935a3de0d8a3c1f497576fdd472acf48bf84507651025fc $cmock/vendor/unity
unpack https://github.com/ThrowTheSwitch/CException/archive/733d3aa659aef76cf9829a3bd27981f11d8a2559.tar.gz \
    14cfd197ad64314da51f6d8f0a7f711bc1cbb0ca39df416a0e958e667b0f2f83 $cmock/vendor/c_exception
