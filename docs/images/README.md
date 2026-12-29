# The images

One page for each image, all [built the same way](../contributing/documentation.md#every-image-page-has-the-same-parts):
what it is for, one command that works, how to read the result and what to do
when it goes wrong.

| I want to | Image |
|---|---|
| Build, test and check C or C++ code | [native-rocky8](native-rocky8.md) |
| Fuzz a function, or a program that reads files | [qa-native](qa-native.md) |
| Fuzz a network protocol | [qa-protocol](qa-protocol.md) |
| Let agents search code, documents and exported programs | [search](search.md) |
| Look inside a program with Ghidra | [ghidra-reader](ghidra-reader.md) |
| Find secrets, known vulnerabilities and packages | [scanners](scanners.md) |
| Build and test a web app | [frontend-node-toolchain](frontend-node-toolchain.md) |
| Test a web page in Chromium and Firefox | [frontend-browser](frontend-browser.md) |
| Make a tool image of my own | [tools-base](tools-base.md) |

Every first run is checked in CI, on Linux. In WSL on Windows, only fuzzing a
program and the servers for agents were tried by hand, with Docker inside WSL.
Docker Desktop was not tried.

## When a container can't use your folder

This can happen with every image, most often on a network drive or in a folder
that several people share.

| You see | Why | Do this |
|---|---|---|
| Docker's `error while creating mount source path` or `invalid mount config` | Docker opens folders as root. A network drive, such as a home folder on NFS, often gives root no access, although you have it. Or the folder isn't there | Make the folder first, with `mkdir -p`. If it still fails, use one on a disk of this machine, for your project and for the results |
| `Permission denied`, `EACCES` or `cannot write to` from the program in the image | `--user "$(id -u):$(id -g)"` gives the container your user and your first group only. The folder may be open to you through another group | Add `--group-add "$(stat -c %g FOLDER)"` to `docker run`, or use a folder of your own |

No option of an image can help in the first case, because the image never
starts. The setup, `spt init`, looks for such a folder and
[asks for another](../tasks/testing-pack.md#if-your-home-folder-is-on-a-network-drive).
