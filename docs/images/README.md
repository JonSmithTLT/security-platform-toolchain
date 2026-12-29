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

## Where your files go

SPT makes one folder, `spt-data`, in the place that you name in `spt init`. At first
that is your home folder. The commands on these pages find it by themselves, because
`~/.config/spt/folder` holds its path. Its parts:

| In `spt-data` | What |
|---|---|
| `exports` | Programs that you exported with Ghidra. Agents can search them |
| `documents` | Text documents that you put there. Agents can search them |
| `results` | What fuzzing and the scanners wrote |
| `servers` | Settings, token and search index of the servers |
| `vulnerability-data`, `grype-db` | The data for the scanners |
| `examples` | The first run of each page |

To take another place, run `spt init --work PLACE`. An output folder in a command of your own can still be
any folder. **From an earlier version**, your folders stay where they are. `spt-data` gets links to those in
the same place, and to the exports and documents that the servers read. Outside stay the images, which Docker keeps, the login
of your Ghidra Server, and the settings of Claude Code and Codex.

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
