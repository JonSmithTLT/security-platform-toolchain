"""Start the pinned bridge without its own time limits. The reader decides how long to wait, see waiting.py.

The bridge gives up on most requests after 30 seconds. A large program needs more only to open.
"""

import sys

SECONDS = 14 * 24 * 3600


def main():
    from bridge_mcp_ghidra import cli, dispatch

    for name in dispatch.ENDPOINT_TIMEOUTS:
        dispatch.ENDPOINT_TIMEOUTS[name] = SECONDS
    sys.argv[0] = "bridge-mcp-ghidra"
    return cli.main()


if __name__ == "__main__":
    sys.exit(main())
