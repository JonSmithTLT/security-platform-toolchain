#!/usr/bin/env bash
# images/scanners/list-scanners.sh
# The image's default command: name the checks. Nothing was scanned, so exit 20, as the checks do. Somebody who asks for
# the help gets 0.
case "${1:-}" in
    -h | --help) exec python3 -I /usr/local/lib/spt/scan_help.py list-scanners ;;
esac
python3 -I /usr/local/lib/spt/scan_help.py list-scanners >&2
exit 20
