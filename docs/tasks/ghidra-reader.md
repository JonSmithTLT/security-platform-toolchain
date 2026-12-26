# Check and build the Ghidra reader image

The [image page](../images/ghidra-reader.md) shows how to get the image and what
it does. Use this guide to check the image itself on a new machine, or to build
it, also with another version of Ghidra.

| To | Open |
|---|---|
| Analyze a file on disk, run a script, or let an agent read a local project | [Local Ghidra workflows](ghidra-local.md) |
| Put another Ghidra into the image, from your own zip | [Use your own Ghidra](ghidra-replace.md) |
| Read a program on a Ghidra Server | [Server and MCP walkthrough](ghidra-server.md) |
| Let an agent research programs, or compare data between them | [Research](ghidra-research.md), [data](ghidra-data.md) |
| Export everything about a program | [Verbose export](ghidra-verbose-export.md) |
| Export the list of functions of a program on a server | [Saved-program export](ghidra-export.md) |

## Check the image

Run this in Bash on Linux x86-64, in the repository folder, with the image
loaded or built. The example needs a C compiler on the host.

```bash
image=registry.internal/security-platform/spt-ghidra-reader:latest
local_run=(docker run --rm --pull=never --network=none --read-only
  --user "$(id -u):$(id -g)" --cap-drop=ALL
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m)
"${local_run[@]}" "$image" doctor
```

For rootless Podman, write `podman` for `docker`, here and in the other Ghidra
guides, and replace the `--user` option with
`--userns=keep-id:uid=1001,gid=1001`. Podman has its own store: copy the image
there with `docker save "$image" | podman load`. If a container can't read or write your
folders, use the [Linux access check](linux-container-access.md).

`doctor` should print [an answer](answers.md) with `status` equal to `ok`. It checks the installed compiler,
JAR, classpath groups, Python packages and the help of the bridge, and prints
the versions of Ghidra, Temurin, Python and MCP. A server needs its own test.

```bash
sample=$(mktemp -d)
cc -O0 -g -o "$sample/temperature" examples/ghidra-reader/temperature.c
sha256sum "$sample/temperature"
"${local_run[@]}" -v "$sample:/sample:ro,Z" "$image" describe /sample/temperature
```

Expect `name` equal to `temperature`, the printed SHA-256, processor
`x86` and `analysis` equal to `disabled`. The function count is what
Ghidra sees immediately on import and varies with compiler and flags.
The reader does not execute the program. It copies one regular file of
1 byte to 16 MiB, disables automatic analysis, runs the packaged metadata
script and discards the project. Allow 90 seconds for the launcher.
Use a directory of its own for `:Z`, because that option can relabel it.

Try a missing filename. Expect exit 1 with `status` equal to `error`,
`data` equal to `null` and `error.code` equal to `IMPORT_FAILED`.

```bash
if "${local_run[@]}" -v "$sample:/sample:ro,Z" "$image" describe /sample/missing; then
  echo "Unexpected success" >&2
  exit 1
fi
```

If `doctor` fails, check the image ID and writable executable scratch
space first. If only `describe` fails, retry the known example and check
the mount, file size, available memory and permissions. A successful
import establishes local metadata access only.

## Build it

On a machine with internet, with Docker, CPython 3.11 and pip, in the repository
folder:

```bash
make ghidra-reader
```

It downloads Ghidra, the JDK and the Python packages, checks each against its
pinned checksum, and keeps it in `data-bundles/sources/ghidra-reader/` for the
next build. The first build takes about four minutes and needs 700 MB for the
downloads. The image gets the
name that all guides use. To move it to another machine,
[make an SPT pack](testing-pack.md#make-a-pack).

To use another Ghidra that you already have as a zip, don't build:
[put it into the finished image](ghidra-replace.md). That needs no internet.

To build with another version from its public release, first make a reviewed copy of the profile, as
[Change the versions](../contributing/ghidra-reader.md) describes. Then give
that file:

```bash
make ghidra-reader READER_PROFILE=/path/to/profile.json TAG=trial
```

An SPT pack holds only the version of the repository. Move an image of your own
with `docker save -o reader.tar IMAGE`, and load it with `docker load -i reader.tar`.

The [builder](../../commands/ghidra_reader/build.py) also gives the image the
name `localhost/spt-ghidra-reader:FINGERPRINT`. The fingerprint is that of the
recipe, the programs, the profile and the base image. The first 24 characters of
`data.build_sha256`, which `doctor` prints, are the same.
