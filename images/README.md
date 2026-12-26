# images

One folder for each SPT image, with the image's name. Each holds the recipe
(`Dockerfile`), a README about the recipe, and the files that only this image
needs. To use an image, start with [its page](../docs/images/README.md) instead.

| Folder | What the image is for |
|---|---|
| [`native-rocky8`](native-rocky8/README.md) | Build, test and check C and C++ |
| [`qa-native`](qa-native/README.md) | Fuzz C and C++ code, and study its crashes |
| [`qa-protocol`](qa-protocol/README.md) | Fuzz a program over the network |
| [`ghidra-reader`](ghidra-reader/README.md) | Read programs in Ghidra |
| [`search`](search/README.md) | The search servers for agents |
| [`scanners`](scanners/README.md) | Find secrets and known vulnerabilities, and list packages |
| [`frontend-node-toolchain`](frontend-node-toolchain/README.md) | Build web apps offline |
| [`frontend-browser`](frontend-browser/README.md) | Test web apps in Chromium and Firefox |
| [`tools-base`](tools-base/README.md) | The base of every image here, and the compilers and Node that two of them share |
