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
