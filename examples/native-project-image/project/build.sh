#!/usr/bin/env bash
# The project's own build script. It knows nothing about the image.
set -euo pipefail
cd "$(dirname "$0")"
preset=${1:-gcc16}
cmake --preset "$preset"
cmake --build --preset "$preset"
ctest --preset "$preset"
