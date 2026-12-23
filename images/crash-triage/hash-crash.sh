#!/usr/bin/env bash
set -euo pipefail
exec python3 /usr/local/lib/spt/crash_report.py --hash "$1"
