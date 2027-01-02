# A workplace that looks lived in

**Bottom line:** `visit.py` takes the files of a release through an invented, messy workplace, as a new user with only the
release's own guide would. At each step SPT either works, or says what is wrong and its advice then works. No release goes
out before it passes. A visit takes 15 to 25 minutes on four cores.

SPT's other tests use clean machines and tidy projects. This one has what people really have.

| | What is there |
|---|---|
| The machine | A home folder that Docker can't use, as on a network drive. A `/tmp` that is almost full and runs no programs. A user from a company directory. Claude Code and Codex behind company wrappers, beside copies that somebody once installed by hand. No internet |
| The company | An image that everyone builds in, with prebuilt libraries of its own. A package server with its own certificate |
| The project | 84,000 lines of C, a little C++, 700 tests, 220 documents and 60 pipeline files that all name the same few things. Three branches, a worktree, a submodule and work that is not committed |
| What lies around | A large zip and one that ends in the middle, folders of root, a token in an ignored file, links to nowhere, names with spaces, files that are not UTF-8 |

[`make_workplace.py`](make_workplace.py) writes the project, and [`machine/`](machine/) makes the rest. All names and
contents are invented.

## Run it

You need Docker that may start privileged containers, Python 3.12, about 40 GB of free space, and internet to build the
machine. The machine itself has none. Use a disposable host.

```bash
python3.12 tests/lived-in/visit.py --release RELEASE_FILES --source UNPACKED_SOURCE --keep
```

- `RELEASE_FILES` is a folder with every file of the release page, and `UNPACKED_SOURCE` the unpacked source of the same version.
- `--keep` leaves the machine running. The same command with `--only secrets packages` then repeats only these checks in it, and
  `docker exec -it -u mira -e HOME=/home/mira spt-lived-in bash -l` lets you look around.
- `--vm` makes the machine a virtual one with its own kernel: the home folder is on NFS, SELinux enforces its rules, and systemd
  starts Docker. It needs `/dev/kvm`, about 60 GB, and 10 minutes more. Give it with `--only` too.
  To look around there, use `docker exec -it spt-lived-in ssh -i /system/boot/key -o StrictHostKeyChecking=no mira@127.0.0.1`.
- `--show` prints the end of what SPT said after each check that fails.
- `--home disk` gives an ordinary home folder. `--small` makes a small project, to try the test itself.
- Behind a proxy that changes certificates, `LIVED_IN_BUILD` takes more options for `docker build`.

The visit goes on after a check that fails: it takes the way around that a person would find.

| It says | It means |
|---|---|
| `passed` | It works, or SPT said what to do and that helped |
| `FAILED` | A fault. The exit code is then 1, as when the way around a fault doesn't work |
| `open` | It fails too, but only a later version promises it |
| `BROKEN` | The test itself stopped, so nobody knows. The exit code is 1 |

`lived-in.json` has every command that was typed and what it printed. It also has the invented token of the project, so a
secret scanner can find it there.

## The agent that nobody tells about SPT

An agent has to use SPT with only what the setup installs. If a person has to explain SPT to it, or to add a text to
`CLAUDE.md`, that is a fault. So the real Claude Code and Codex start in the project, and [`model.py`](model.py) stands in
for the model behind them. It costs nothing and needs no account. It writes down everything that a model would be told, calls
SPT's tools and keeps their answers.

This shows that an agent can know SPT and use it. Whether a real model chooses to is another question, and only a run with one
answers it.

## Add a check

Every fault that somebody reports becomes a check here, before it is repaired.

1. Put what caused it into the project or the machine.
2. Write a function in [`visit.py`](visit.py) with `@check(name, title, since)`. `since` is the first version that has to pass, or
   `None` while nobody has promised it.
3. Take what is right from `facts.json`, never from SPT. Raise `Failed` with what a user would see. Any other error counts as
   a fault of the test.
4. Run it on the version that has the fault. **A check that passes there proves nothing.**

## What it can't show

- **A real network drive, SELinux and systemd**, without `--vm`. The home folder is then a FUSE mount, which keeps root out as
  NFS does with `root_squash`. With `--vm`, Docker runs as it does after an install, without SELinux labels on its containers. Only
  the check `runs-labels` turns them on, and only for `spt run`.
- **The frontend images** on a project of the company. Only their examples run here.
- **A wrapper that the setup can't see**: one that is not on the `PATH`, an alias, or a name without `claude` or `codex`.
- **Real company software**: its wrappers, proxy, package server and Ghidra Server are stand-ins, or missing. Programs that watch
  or block others are missing too.
- **Time and size**: servers that run for weeks, Ghidra on 50,000 functions, a night of fuzzing. Other tests of a release do that.
- **What a person makes of a message.** A first-time user stays part of each release.
