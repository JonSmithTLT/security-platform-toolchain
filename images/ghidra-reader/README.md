# ghidra-reader

This folder holds the recipes of the image `ghidra-reader`. To use the
image, start with [its page](../../docs/images/ghidra-reader.md).

| File | What it is |
|---|---|
| [`Dockerfile`](Dockerfile) | The reader on top of [`tools-base`](../tools-base/README.md): Java, Ghidra and the Python packages |
| [`Dockerfile.replace`](Dockerfile.replace) | Another Ghidra in a finished reader, for [`spt replace-ghidra`](../../docs/tasks/ghidra-replace.md) |

`commands/ghidra_reader/build.py` builds the reader, because it first checks and
stages the Ghidra files. The [reader guide](../../docs/tasks/ghidra-reader.md)
has the commands.
