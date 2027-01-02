# Load the SPT pack

An SPT pack is one folder that brings SPT to a machine without internet: the images, the
repository with its guides, and what you need to rebuild the build images
there. `CONTENTS.md` says at its top whether it is a release or a testing build
that somebody made in between, and lists every archive with its size. You need Rocky Linux 8 on
x86-64, about three times the size of the pack as free space (about 30 GB for a whole release), and access to
Docker for your own user. Another Linux works too, also in WSL. Install Docker, Git and Python 3.12 there first.

In the pack, this page is `START-HERE.md`. Its links to other pages work after the setup,
in `~/spt/docs/tasks/testing-pack.md`.

## Start here

If you have the files of a release page, `scripts/spt init` in the source of SPT next to them does all
of this section. It finds the files, says if part of one is missing, checks and unpacks them, and starts the setup. You can also check
and unpack them as that page says, and go on with `init` below. To add a job later, download its files and the `.sha256`
file into the folder where the unpacked one is, and do the same again. When everything works, you can delete the
downloaded files.

Work in the pack's folder. In WSL, copy it to your Linux home folder first,
because files under `/mnt/c` are slow.

If you checked the files as the release page says, go straight to `init` below. The next two checks are for a pack that
you got in another way. First compare what this prints with the
SHA-256 that you got separately from the pack. If it differs, run nothing from the pack:

```bash
sha256sum SHA256SUMS
```

The list covers the script too, so check that before you start it:

```bash
grep '  spt-pack.sh$' SHA256SUMS | sha256sum -c
```

Then run one command, as yourself:

```bash
bash spt-pack.sh init
```

It checks all other files. Then it checks this machine, asks what
you want to do, and shows the whole plan before it changes anything. It loads
only the images for your choice, tries each one with a small example, and ends
in your workspace, which shows how to start on your own work. If something is
missing on the machine, it says how to fix it, and you run it again.

The repository with all guides is then in `~/spt`. To come back or to add a
job, type `spt` in any folder, which opens [the menu](menu.md), or run `~/spt/scripts/spt init`. Keep the pack for that, because later jobs
load their images from it. If the archive of an image was left behind, the setup
names that file and changes nothing.

Pick jobs with the arrow keys and Space, or with their numbers, then press
Enter. On a job that you moved to and did not pick, Enter picks it first. `q`
stops at any question. `NO_COLOR=1` in front of the command turns the
colors off, and output to a file is plain text. Without questions, name the jobs:
`bash spt-pack.sh init --for build fuzz`. They are `build`, `fuzz`, `protocol`,
`ghidra`, `search`, `scan`, `web` or `all`. For `search`, add `--projects` with the
folder that contains your Git checkouts.

## If your home folder is on a network drive

Docker opens folders as root, and an NFS server usually gives root no access. Then no container can use
your home folder, although you can. The setup tries this before its examples. If it does not work, it
says so and asks for another place. Give one on a disk of the machine, or name it at the start:

```bash
bash spt-pack.sh init --work /scratch/$USER
```

[SPT's folder](../images/README.md#where-your-files-go) is then there, with the examples, results and exports and the
servers' settings, and later visits and the commands of the guides use it. The guides and the login of your programs stay in your home
folder. So do not change `HOME` instead: Claude Code and Codex read their settings from it, and one
that you start the usual way would not see SPT's servers.

If you did change `HOME` for 1.0, go back to your usual one, and [move to the new pack](#move-to-a-newer-pack) from
there. It finds the old setup by its servers, which must run.

This does not move your own code. A container cannot use a project in such a home folder
either, so keep the folder for `--projects` on a disk of the machine too.

## Move to a newer pack

Run this in the folder of the new pack:

```bash
bash spt-pack.sh upgrade
```

It checks the pack, shows what it will do and asks once. Then it works in this order:

1. **It prepares the new version beside the old one.** The old one stays in use.
2. **It switches:** the servers stop, `~/spt` and `~/spt-pack` change places with the new ones, and the name `latest`
   moves to the new images. The setup of the new version then starts the servers with your settings, and updates
   Claude Code, Codex, and SPT's skills and agents.
3. **It checks the result:** each server is healthy, runs the new image and gives the right answer to a question whose
   answer is known, and the example of each other image works.
4. **If anything fails, it goes back to the old version by itself** and checks that one too.

It moves the images that you already use, and starts them for the same jobs. To add a job afterwards, run
`~/spt/scripts/spt init`.

**What stays as it is:** your projects with their `spt.toml`, your fuzzing and scan results, the exports and
documents that agents search, the vulnerability data, and the servers' token, ports and memory limits. Claude Code and Codex get
new entries, which also work after `spt-version back`. The setup of 1.0 then says that these clients are `NOT set up`, because it
does not know the entries. Your own changes to files in `~/spt` stay with the old version. Read what changed for scripts and
sites of your own in [the guide for moving to 2.0](../../MIGRATING-2.0.md).

**If you set up 1.0 with another `HOME`**, run `upgrade` with your usual one. It says which folder it found. The servers
go on with their token, ports, index and exports, and the `claude` and `codex` that your shell finds get them. If there are others, it
names the command for them. Keep the other folder: the servers' settings, the index and your exports stay in it, and
`spt-version back` needs its `spt` and `spt-pack`.

**Before:** let running jobs end, or stop fuzzing with Ctrl+C. The command does not start while one of SPT's images
runs a job. A campaign with a `--state-dir` goes on later with `--resume`. AFL++ and libFuzzer do that only while the
program and the system libraries that it loads are the same. If the new image has newer ones, `--resume` says so, and
[`--from-campaign`](qa-rocky8.md#engines-and-expansion) takes the inputs along to a new campaign. The servers must run,
because the old version has to answer the same questions first. If they do not, it says how to start them.

**Afterwards:**

- If [agents may start jobs](agents-allowed.md), and nobody asked you yet about the note that tells them about SPT, the upgrade asks at its end. After one
  with `--yes`, the next setup asks.
- Start a new session in Claude Code and Codex.
- Build your project images again, because each one still has the old version in it, and use a new build folder.
- If you put [your own Ghidra](ghidra-replace.md) into the image, do that again. The old image stays, with a name
  that begins with `own-` if it had no other one.
- For clients on Windows, copy the [skills and agents](mcp-servers.md#skills-and-agents-that-come-with-it) again.
- To scan with the vulnerability data of a newer pack, move `grype-db` and `vulnerability-data` in [SPT's folder](../images/README.md#where-your-files-go) away and
  [add the data](#add-the-data-later) again.

If the new pack was made on the same day and from the same commit as the old
one, there is nothing to move to. Run `bash spt-pack.sh load` instead, because its images have
the same versions, and `init` would keep the ones that are loaded.

### Go back to the old version

The upgrade puts a small program into `~/.local/bin`, outside both versions, so it also works when a version does not:

```bash
spt-version back
```

It takes seconds and does not need the old pack. Your work in the new version stays with the new
version, and `bash spt-pack.sh upgrade` in the new pack brings that back.

A protocol fuzzing campaign that began in 2.0 does not go on in 1.0. Keep its state folder for
later, and begin a new one. If you export a program again with 1.0, the search index loses the earlier C that
2.0 had kept for it.

If Docker no longer has an old image, it names that image and the version of the pack that has it, and changes nothing.
Load it from that pack with `bash spt-pack.sh load NAME`, then repeat the command.

`spt-version` alone shows which versions are here and which one is in use. If the shell does not find
it, sign in again or run `~/.local/bin/spt-version`.

### After a power cut or a crash

Nothing is lost, because both versions are complete until you remove one. `spt-version` says that a move did not
finish. `spt-version finish` puts the newer version into use, and `spt-version back` the older one.

### Free the space of the old version

Until now both versions take space. For all images of 1.0.0-rc.1 that is about 7 GB. When you are sure that you
stay, name the old one, such as `1.0.0-rc.1`:

```bash
spt-version remove OLD_VERSION
```

It removes SPT's own images of that version, its repository and its tools. Images that you built from SPT's recipes, images of other programs, your project images and all data stay.
It keeps what is still needed, and says why:

| It says | Do this |
|---|---|
| `no newer one is loaded` | Load the new one, such as `bash spt-pack.sh load scanners`, and run `remove` again. If you don't need that image at all, remove all its names with `docker image rm`. `docker image ls` shows them, also those with [a second name](image-names.md) |
| `used by the container` | Look at it with `docker ps --all`. If it is a job of yours, let it end. One that has ended goes away with `docker rm NAME`. Then run `remove` again |
| `because you changed or added files in it` | It lists changed and added files, also those that Git ignores, changes that you put aside, and your own commits. If the folder of the old pack was gone before the upgrade, it cannot tell for the tools, and says so. Save what you need, then delete the folder that it names |

A project image that was built on the old version still holds its layers. The space comes back when you build
it again and remove the old one.

The rest is ordinary folders: delete the folder of the old pack and the files that you downloaded for it.

## Load it

These are the same steps by hand. Skip them if you used `init`.

1. **Check the files.** Compare the first line that this prints with the
   SHA-256 that you got separately from the pack:

   ```bash
   bash spt-pack.sh check
   ```

2. **Only if Docker, Python 3.12, Git, jq or make is missing:** install what is
   missing from the pack. Skip this when your site has its own Docker packages.

   ```bash
   sudo bash spt-pack.sh host
   sudo usermod -aG docker "$USER"   # then sign out and in again
   ```

   Docker cannot be installed next to Podman's `runc`. If dnf reports that
   conflict, decide with your administrator which one stays.

3. **Load the images and try each one.** The test runs a small job in every
   image as you, without a network, in about two minutes.

   ```bash
   bash spt-pack.sh load
   bash spt-pack.sh test
   ```

4. **Unpack the rest and get the repository:**

   ```bash
   bash spt-pack.sh unpack ~/spt-pack
   git clone --branch spt-testing-pack ~/spt-pack/tools/spt.bundle ~/spt
   ```

`load native-rocky8 qa-native` loads only these two, and `test` takes names too.
Layers that several images have are in `images/shared-1`, `shared-2` and so on, once for all of them.
`CONTENTS.md` says which image needs which. If you leave archives behind, keep those: `load` names one that
is missing.
If `check` finds a damaged or missing file, copy that file again.

## What to try first

All paths are in `~/spt`. Each image has the tag `latest`, so the names in the
guides work: `registry.internal/security-platform/spt-NAME:latest`. The names
are at the end of `CONTENTS.md`. The images can have [the name of your own registry](image-names.md) too.

| To | Read | Image |
|---|---|---|
| Build and test a C or C++ project | `docs/images/native-rocky8.md` | `native-rocky8` |
| Fuzz a component | `docs/images/qa-native.md` | `native-rocky8`, `qa-native` |
| Fuzz a network protocol | `docs/images/qa-protocol.md` | `qa-protocol` |
| Export a Ghidra program | `docs/images/ghidra-reader.md` | `ghidra-reader` |
| Let agents search code and programs | `docs/images/search.md` | `search` |
| Look for secrets and known vulnerabilities, list packages | `docs/images/scanners.md` | `scanners` |
| Build and check a web frontend | `docs/images/frontend.md` | `frontend` |

For the agent servers, one command is enough once the images are loaded:

```bash
python3.12 ~/spt/mcp-servers/setup.py --projects ~/code
```

To let agents also research programs on your Ghidra Server, add `--ghidra` and
`--ghidra-image registry.internal/security-platform/spt-ghidra-reader:latest`.
The setup then asks for the login, as `docs/tasks/mcp-servers.md` explains.

The command connects the agents that are installed on the same system. If SPT is in WSL
and Claude Code or Codex is on Windows, connect them on the Windows side, as
`docs/tasks/mcp-servers.md` explains.

The file jobs in `~/spt-pack/tools/file-jobs` need no image. Follow its
`START-HERE.md`, with `~/spt-pack/tools/file-jobs-receipt.json` as the receipt.
The check in step 1 covers that receipt.

## The vulnerability data

`data/` has the two databases that the vulnerability scanners read, from Grype
and OSV. A pack can come without them, and a release always does. They hold
public advisories. Some of those quote exploit code and
proofs of concept (PoCs), and both list known malicious packages. Antivirus
programs and other security filters can therefore warn about these files or
block them, which is why they have a folder of their own. The databases are
only read, never run. `data/FILES.sha256` lists every file in the archive.

If your pack has the folder, you can leave it behind as a whole, and copy it into the
pack later. Then run `check` and `unpack ~/spt-pack` again. Without it:

- `run-image-scanner` (known vulnerabilities in an image) does not work. It
  needs `grype-db`.
- `run-osv-scanner` (known vulnerabilities in lockfiles) does not work. It
  needs `osv`.
- Everything else works, secret scanning and package lists included.

After `unpack`, the data is in `~/spt-pack/vulnerability-data`. The guides look for it as `vulnerability-data` in
[SPT's folder](../images/README.md#where-your-files-go), so move or link it there. Import `grype-db`
once, as `docs/tasks/vulnerability-check.md` shows, and mount `osv` at `/osv-db`.

### Add the data later

When the pack came without `data/`, or when you want newer data, fetch it on a connected Linux
machine, in a checkout of the same version of SPT:

```bash
make data-fetch-grype-db
OSV_ECOSYSTEMS="Rocky Linux,PyPI,npm,OSS-Fuzz" bash data-bundles/fetch/fetch-osv-db.sh data-bundles/sources
```

Each command downloads today's data. If a part does not arrive, it fails, names the part and keeps
the data of the last good run, so go on only when both end without an error. `fetched_at` in the
`metadata.json` of each folder says when the data was fetched.

Carry `data-bundles/sources/grype-db` and `data-bundles/sources/osv` to the offline machine, and put
both in the folder `vulnerability-data` in [SPT's folder](../images/README.md#where-your-files-go). Not in the pack itself: `check`
accepts only the files that it was made with. Then this imports the
Grype database and tries a scan:

```bash
~/spt/scripts/spt init --for scan
```

It keeps a database that is already in `grype-db` there, so move an old one away first.

## What is in the images

`reports/README.md` in the pack counts the packages of each image and the known
vulnerabilities on the day of the pack. For each image it has:

- `NAME.packages.json.gz`: the packages that Syft finds. Programs that were built
  from source, such as AFL++, are not in it.
- `NAME.vulnerabilities.tsv`: one row for each known vulnerability of a package,
  with its severity and the version that fixes it. The advisory texts are not in it. A pack without `grype-db` doesn't have this file.

Copy `reports/` with the pack even when you leave archives behind: `check` expects
it. To check a list again later, with a newer database, unpack it in your own
folder and follow "Check a stored list" in `docs/tasks/vulnerability-check.md`:

```bash
gzip -cd /path/to/pack/reports/native-rocky8.packages.json.gz > packages.syft.json
```

## Rebuild or extend an image without internet

`~/spt-pack/rebuild` has the Rocky packages of both build images, the packages
that projects often need (such as `openssl-devel`), the AFL++ source and the
Python packages of the search image.

**Add packages to the build image**, in your project's Dockerfile:

```dockerfile
FROM registry.internal/security-platform/spt-native-rocky8:latest
USER 0:0
RUN --mount=type=bind,from=site-repos,target=/run/site-repos \
    dnf -y --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' --setopt=install_weak_deps=False \
        install openssl-devel && dnf clean all
USER 1001:1001
```

```bash
docker build --network=none --build-context site-repos="$HOME/spt-pack/rebuild/site-repos" -t my-build:1 .
```

`ls ~/spt-pack/rebuild/site-repos/packages` shows what you can install this way.

**If your site has a Rocky 8 mirror**, use both together, in a copy of that
folder. The original stays as it is, for builds without a network. Copy only the
`.repo` file of the mirror, and see what it has:

```bash
repos="$HOME/spt-site-repos"
mkdir -p "$repos" && rm -rf "$repos/packages"   # packages of an older pack
cp -r ~/spt-pack/rebuild/site-repos/. "$repos"/
cp /etc/yum.repos.d/YOUR-MIRROR.repo "$repos"/
sitednf() {
    docker run --rm --user 0:0 --entrypoint dnf -v "$repos:/run/site-repos:ro" \
        registry.internal/security-platform/spt-native-rocky8:latest --setopt=reposdir=/run/site-repos "$@"
}
sitednf repolist
sitednf list cjson-devel
sitednf provides '*/cJSON.h'
```

`repolist` must show `spt-pack` and the mirror's BaseOS and AppStream. Many
`-devel` packages are in PowerTools, and some, such as `cjson-devel`, are only in
EPEL, so look for those two as well. `list` answers for one package, and
`provides` finds the package that has a file. Then build with this folder and
with a network. dnf refuses packages without a valid signature, whatever the
`.repo` file says:

```bash
docker build --build-context site-repos="$HOME/spt-site-repos" -t my-build:1 .
```

| If | Do this |
|---|---|
| PowerTools or EPEL is not in `repolist` | Look in the `.repo` file: it can be there with `enabled=0`. Otherwise ask who runs the mirror to add it |
| dnf reports a certificate or a key | Put the site's CA file or the key, such as EPEL's, in `~/spt-site-repos`, and name it by its path under `/run/site-repos`: see `docs/tasks/offline-image-maintenance.md` |
| No repository has the package | Put the library's source in your project and build it in the project image, or bring the package in the next pack with `--extra-rpm` if Rocky has it |

**Rebuild an image from its recipe**, in `~/spt`:

```bash
in="$HOME/spt-pack/rebuild"
spt=registry.internal/security-platform
offline=(--network=none --build-context site-repos="$in/site-repos" --build-context aflpp-source="$in/aflpp-source"
         --build-arg COMPILERS_IMAGE="$spt/spt-compilers:latest")

docker build "${offline[@]}" -f images/native-rocky8/Dockerfile -t "$spt/spt-native-rocky8:mine" .
docker build "${offline[@]}" -f images/qa-native/Dockerfile -t "$spt/spt-qa-native:mine" .
docker build --network=none --build-arg BASE_IMAGE="$spt/spt-tools-base:latest" \
    --build-context wheels="$in/search-wheels" -f images/search/Dockerfile -t "$spt/spt-search:mine" .
```

## What is not in the pack

- **The inputs to rebuild the other images:** the Ghidra reader, `qa-protocol`,
  the scanners, the frontend image and `tools-base`. Their recipes download
  from the internet. You can still build on top of them with `FROM`, for example
  to replace a script.
- **Codex and Claude Code**, and any model.
- **Your own software:** compilers other than GCC 8.5, GCC 16 and Clang, and
  libraries that are not in `rebuild/site-repos/packages`.
- **Newer packages.** The Rocky packages are those of the day of the pack.
- **The retired images**, such as `protocol-fuzzing` and the Ubuntu ones.

## Make a pack

Every release from 1.0 on has a pack on [the releases page](https://github.com/JonSmithTLT/security-platform-toolchain/releases).
To make one of another commit, use a connected Linux x86-64 machine with Docker and Python 3.12, from a
clean checkout of the commit that you want to pack:

```bash
make data-fetch-grype-db
OSV_ECOSYSTEMS="Rocky Linux,PyPI,npm,OSS-Fuzz" bash data-bundles/fetch/fetch-osv-db.sh data-bundles/sources
make testing-pack
```

It builds every image again, writes the pack to `artifacts/testing-pack/spt-testing-DATE-COMMIT`,
and prints its sizes and the SHA-256 to send separately. Keep about 45 GB free. It takes about 30 minutes.
Up to three steps run side by side, and each line of their output begins with the name of its step.
If it fails or you stop it, run the same command again: it goes on with the
finished parts, which are in `artifacts/testing-pack/.spt-pack-testing-DATE-COMMIT`
and in Docker. Delete that folder to start from zero, for example to get newer
packages. Another commit, other options or other data never use those parts.

Options go in `PACK_ARGS`:

| Option | Use it to |
|---|---|
| `--split 650M` | Make no file larger than this, for a transfer with a size limit |
| `--data` | Leave out the vulnerability data. Name folders to choose others. The images are scanned with the Grype database either way, if you fetched it |
| `--version 1.0.0-rc.1` | Give the images and the folder this version instead of the date and the commit |
| `--extra-rpm NAME...` | Add Rocky packages, with what they need, for your project images |
| `--output FOLDER` | Write the pack somewhere else |
