# ghidra-reader

This folder holds the recipes of the image `ghidra-reader`. To use the
image, start with [its page](../../docs/images/ghidra-reader.md).

| File | What it is |
|---|---|
| [`Dockerfile.base`](Dockerfile.base) | The Rocky Linux 8 base with Java and Python |
| [`Dockerfile`](Dockerfile) | The reader on top of that base |
| [`Dockerfile.replace`](Dockerfile.replace) | Another Ghidra in a finished reader, for [`spt replace-ghidra`](../../docs/tasks/ghidra-replace.md) |

`commands/ghidra_reader/build.py` builds the reader, because it first checks and
stages the Ghidra files. The [reader guide](../../docs/tasks/ghidra-reader.md)
has the commands.
