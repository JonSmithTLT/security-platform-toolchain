# security-platform-toolchain

**Bottom line:** SPT is a set of Docker images to build, test, fuzz and research
software on a machine without internet. Find your work in the table. Its page
has one command that you can paste and the output that you should see.

## What do you want to do?

| I want to | Open |
|---|---|
| Build, test and check C or C++ code | [native-rocky8](docs/images/native-rocky8.md) |
| Fuzz a function, or a program that reads files | [qa-native](docs/images/qa-native.md) |
| Fuzz a network protocol | [qa-protocol](docs/images/qa-protocol.md) |
| Let Claude Code or Codex search code, documents and programs together | [search](docs/images/search.md) |
| Look inside a program with Ghidra | [ghidra-reader](docs/images/ghidra-reader.md) |
| Find secrets, known vulnerabilities and packages | [scanners](docs/images/scanners.md) |
| Build and test a web app | [frontend-node-toolchain](docs/images/frontend-node-toolchain.md) |
| Test a web page in Chromium and Firefox | [frontend-browser](docs/images/frontend-browser.md) |
| Make a tool image of my own | [tools-base](docs/images/tools-base.md) |
| Check reports, compare folders or make a list of files, without an image | [File jobs](docs/tasks/file-jobs.md) |

## Get it

Version 1.0 starts with the release candidate
[v1.0.0-rc.1](docs/releases/v1.0.0-rc.1.md). When it is out, its files are on the
[releases page](https://github.com/JonSmithTLT/security-platform-toolchain/releases).
If you see only 0.1 versions there, it is not out yet: do not take one of those, which hold
[other, older images](MIGRATING-1.0.md). Set SPT up from this repository instead, as below.

You need Docker on Linux x86-64, or in WSL on Windows
([what was tested](docs/images/README.md)).

**You downloaded a release.** Put all its files next to the unpacked source, and run
`scripts/spt init` in the source. It checks and unpacks them, then starts the setup, without internet.
No Python 3.12? Run `bash scripts/spt-init.sh`.

**You got an SPT pack.** Run `bash spt-pack.sh init` in its folder. It asks what
you want to do, sets up only that and shows you how to start, all without
internet. [Its guide](docs/tasks/testing-pack.md#start-here) has the details.

**You have internet.** You also need Python 3.12. Clone this repository and run
`scripts/spt init` in it. It asks the same and builds only the images that you need. Each page also has the
command to build its image. `registry.internal` in the names is only a local
name: there is nothing to pull from. The images can have
[the name of your own registry](docs/tasks/image-names.md) too.

**You need to move SPT to a machine without internet.** Download the files of a
release from 1.0 on, or [make an SPT pack](docs/tasks/testing-pack.md#make-a-pack) yourself. Both have all the
images.

**You got something else.**
[Find its guide](docs/tasks/README.md).

## How the images behave

- **They need no network.** The pages run them with `--network none`, except where
  you may need one, as in your own build. What you open in a browser and the servers
  for agents listen only on your own machine.
- **Your files stay yours.** You mount your folder and give your own user, so the
  results belong to you.
- **The exit code counts.** Each page says what it means. For fuzzing, 0 means
  that the job ran, and not that it found nothing.
- **Pin a version in CI.** The tag `latest` is for trying things by hand.

## Before you rely on it

- [Known limitations](KNOWN_LIMITATIONS.md)
- [Security notes](SECURITY_NOTES.md), also on antivirus programs and the
  vulnerability data
- [Moving from version 0.1](MIGRATING-1.0.md): what replaces each old image and command
- [Moving from 1.0 to 2.0](MIGRATING-2.0.md): what a program that reads SPT's answers has to change

## Change SPT

- [How the repository is arranged](docs/architecture/repository.md)
- [Rules for images](docs/contributing/image-runtime.md) and
  [for documentation](docs/contributing/documentation.md)
- [What CI checks](docs/ci.md), and how to run it yourself
- `make help` lists the commands to build, check and pack

## License

MIT. See [LICENSE](LICENSE).
