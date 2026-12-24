# qa-protocol

This folder holds the recipe of the image `qa-protocol`. To use the image,
start with [its page](../../docs/images/qa-protocol.md). Its
[guide](../../docs/tasks/qa-rocky8.md#protocol-qa-qa-protocol) says how to fuzz
a network program with boofuzz and replay what it found.

The recipe also copies `commands/file_jobs/workers/result-normalizers.py`, which
writes the SARIF file. Rebuild the image after a change to it.
