#!/usr/bin/env bash
set -euo pipefail
gcc -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
    -Wall -Wextra -Werror -o "${HARNESS_BUILD_DIR}/${HARNESS_NAME}" "${HARNESS_WORK_DIR}/harness.c"
