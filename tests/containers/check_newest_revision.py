"""Open a program of a Ghidra Server without a revision, while somebody else saves a newer one.

qualify-reader-server.sh starts this. It writes --before once two clients have revision 2, and waits until --saved is there.
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_shared_reader import Client  # noqa: E402

PROGRAM = {"repository": "Weather", "program_path": "/products/v1/station"}


def opened(client, **revision):
    result = client("open_program", **PROGRAM, **revision)
    assert result["status"] == "ok", result
    row, = result["data"]["rows"]
    assert result["data"]["source"]["revision"] == row["revision"], result
    return row["program_id"], row["revision"]


def comment(client, program):
    result = client("read_function", program_id=program, functions=["poll_sensor"])
    assert result["error"] is None and len(result["data"]["rows"]) == 1, result   # Its imports are of a library that is not open.
    return str(result["data"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    for name in ("--token-file", "--before", "--saved"):
        parser.add_argument(name, type=Path, required=True)
    args = parser.parse_args()
    token = args.token_file.read_text().strip()
    one, two = Client(args.url, token), Client(args.url, token)
    (first, revision), (same, _) = opened(one), opened(two, revision=2)
    assert revision == 2 and first == same, "without a revision it is the same program as with the newest one"
    assert "Reviewed on the server" in comment(one, first)
    args.before.touch()
    limit = time.monotonic() + 120
    while not args.saved.exists():
        assert time.monotonic() < limit, "nobody saved another revision"
        time.sleep(0.2)
    refused = one("functions", program_id=first, offset=0, limit=1)
    assert refused["error"]["code"] == "REVISION_MISMATCH", refused
    # Nothing has to be closed or looked up first.
    newest, revision = opened(one)
    assert revision == 3 and "Saved while it was open" in comment(one, newest)
    assert [row["revision"] for row in one("programs")["data"]["rows"]] == [3]
    assert opened(two) == (newest, 3)
    print("Without a revision, two clients got the newest one before and after somebody saved another")


if __name__ == "__main__":
    main()
