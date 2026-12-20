#!/usr/bin/env bash
# Keep the installed batch command and let the checked worker report its status.
set -euo pipefail
exec python3 /usr/local/lib/spt/diff-impact.py
