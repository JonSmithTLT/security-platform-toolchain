# Changelog

**Bottom line:** the main point of each version, newest first. The title of a version links to all that changed in it.

## [2.2.0-rc.1](docs/releases/v2.2.0-rc.1.md)

**`spt` starts the daily jobs of a project: build, test, fuzz, scan, export, and a web app.** Nobody fills in paths or images any more,
and every run can be found, compared and done again. Every command explains itself with `--help`, and agents can start jobs without a question.

**You need to:** run [one command to upgrade](docs/tasks/testing-pack.md#move-to-a-newer-pack). If a script of yours runs `spt` alone
or reads `ok`, [read two points](docs/releases/v2.2.0-rc.1.md#what-you-need-to-do).

## [2.1.2-rc.1](docs/releases/v2.1.2-rc.1.md)

**A Ghidra export now says truthfully what it is doing, and what program it reads.** Each step is named after its real work, a slow
function is named, and the top of the screen shows the SPT version, debug info and compiler. Small functions no longer wait for giant ones, if there is another core.

**You need to:** run [one command to upgrade](docs/tasks/testing-pack.md#move-to-a-newer-pack). If a program of yours shows
SPT's step texts, [read one point](docs/releases/v2.1.2-rc.1.md#what-you-need-to-do).

## [2.1.1-rc.1](docs/releases/v2.1.1-rc.1.md)

**One command tests a web project in Chromium and Firefox, without an install and without internet.** The frontend image also
has packages for graphs, C code and notes, and `npm install NAME` works offline. It holds 2.1 and 2.1.1.

**You need to:** run [one command to upgrade](docs/tasks/testing-pack.md#move-to-a-newer-pack). If a script or an
image of yours builds on the frontend image, [read two points](docs/releases/v2.1.1-rc.1.md#what-you-need-to-do).

## [2.0.0-rc.1](docs/releases/v2.0.0-rc.1.md)

**Everything in SPT answers in one form, so one program can read it all.** Fuzzing names the bugs behind its AFL++ crashes,
a replay says whether your fix helped, and a stopped Ghidra analysis can go on.

**You need to:** run [one command to upgrade](docs/tasks/testing-pack.md#move-to-a-newer-pack), and change
[your own programs that read SPT's answers](MIGRATING-2.0.md#one-form-for-all-answers).

## [1.0.0](docs/releases/v1.0.0.md)

**New, fewer images, all on Rocky Linux 8, and one guided setup that works without internet.** It is 1.0.0-rc.1 with one
repair of that setup.

**You need to:** change [the names of images and commands](MIGRATING-1.0.md) if you come from 0.1. From 1.0.0-rc.1, nothing.

## Older versions

The 0.1 versions are on the [releases page](https://github.com/JonSmithTLT/security-platform-toolchain/releases).
