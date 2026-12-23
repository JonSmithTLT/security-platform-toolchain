#!/usr/bin/env bash
set -euo pipefail
# crash_report.py finds out which tool wrote the log; the name of this command is kept for its callers.
exec python3 /usr/local/lib/spt/crash_report.py "$1"
