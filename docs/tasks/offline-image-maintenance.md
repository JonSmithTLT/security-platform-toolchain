# Maintain the Rocky 8 build images without internet

Rebuild the [build image](native-ci.md) and a [project image](native-build.md#make-a-project-image) on a
machine with no internet. You need a Rocky Linux 8 mirror with BaseOS, AppStream and PowerTools, a local container
registry, and this repository's source snapshot. Run from Bash on Linux x86-64 with Docker 23 or later. The examples
use `registry.example.internal` and `mirror.example.internal`: use your own names.

- **The recipes need BuildKit**, which Docker 23 and later use by default. The legacy builder (`DOCKER_BUILDKIT=0`)
  cannot read them. Neither recipe has a `# syntax=` line, so the build fetches no frontend image.
  `podman build` has the same `--build-context` option: see [what is tested](#what-is-tested).
- **The mirror must keep its module metadata** (`modules.yaml`, which `reposync --download-metadata` copies). `clang`,
  `lld` and `llvm` come from the `llvm-toolset` module. From a repository without it, dnf refuses them with
  `No available modular metadata for modular package`.

## Write the site's repository files

Put the site's dnf repository files in a directory of their own, outside any build context, for example
`$HOME/site-repos/rocky.repo`. A recipe that copies its whole build context would copy them too.

```ini
[baseos]
name=Rocky Linux 8 - BaseOS
baseurl=https://mirror.example.internal/rocky/8/BaseOS/x86_64/os/
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial
sslcacert=/run/site-repos/site-ca.pem

[appstream]
name=Rocky Linux 8 - AppStream
baseurl=https://mirror.example.internal/rocky/8/AppStream/x86_64/os/
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial
sslcacert=/run/site-repos/site-ca.pem

[powertools]
name=Rocky Linux 8 - PowerTools
baseurl=https://mirror.example.internal/rocky/8/PowerTools/x86_64/os/
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial
sslcacert=/run/site-repos/site-ca.pem
```

A build given this directory with `--build-context site-repos="$HOME/site-repos"` works like this:

- dnf reads only the `.repo` files in this directory. The base image's repository files, and with them the public
  mirrors, are not used, and neither is `--enablerepo=powertools`. Enable every repository that you need here.
- The directory is mounted at `/run/site-repos` while dnf runs. Name a CA file or key in it by that path.
- dnf checks the signature of every package, whatever `gpgcheck` says. Rocky's key is in the base image, as above.
  An internal repository of your own needs its key too, for example `gpgkey=file:///run/site-repos/team-key.asc`.
- The files themselves, with any CA file or password, stay out of the image: they are in no layer and not in the
  history. dnf keeps its cache and logs in memory for that step. dnf does import each public signing key that it
  uses into the image's rpm database, which `native-rpms.txt` lists as a `gpg-pubkey-*` package.
- `/opt/spt/native-repos.txt` in the build image names the repositories enabled for dnf, with their URLs. User
  names, passwords, queries and fragments are removed from the URLs, but the host names and paths stay: keep tokens
  out of URL paths. With the public mirrors, every line has the same metalink URL, which names no mirror.

Without `--build-context site-repos`, both recipes use the public mirrors, as before.

The other Rocky 8 recipes take the same `--build-context site-repos` for their dnf steps:
`images/base/Dockerfile.rocky8` (the base of the Ghidra reader), `images/tools-base/Dockerfile` (the
[base for tool images](../../images/tools-base/README.md)),
`images/frontend-node-toolchain/Dockerfile` (the [frontend image](../frontend-node-toolchain.md#updating-the-cache)),
`images/frontend-browser/Dockerfile.rocky8` (the [browser image](../../images/frontend-browser/README.md)),
`images/fuzzing/Dockerfile.rocky8` (qa-native) and
`images/protocol-fuzzing/Dockerfile.rocky8` (qa-protocol). They name the repositories in
`/opt/spt/rocky8-base-repos.txt`, `tools-base-repos.txt`, `frontend-node-repos.txt`, `frontend-browser-repos.txt`, `qa-native-repos.txt` and `qa-protocol-repos.txt`. They keep
their pinned public base. The base for tool images still downloads tini and the jsonschema wheels from the internet.
The browser image downloads its browsers, npm packages and two
libraries. qa-protocol downloads Boofuzz and Scapy: see [Rocky 8 QA](qa-rocky8.md#building).

`images/symbolic/Dockerfile` takes it too, but it writes no list and installs angr from PyPI. For the images that Make
builds, `make tools-base SITE_REPOS="$HOME/site-repos"` passes the directory on, and so do `make symbolic`,
`make frontend-npm-fetch`, `make frontend-node-toolchain` and `make frontend-browser`.

## Put the Rocky base in the local registry

The recipe starts from a pinned public image, which `ROCKY_IMAGE` replaces. Copy it once, on a connected machine, or
take the copy that your registry team provides:

```bash
docker pull docker.io/library/rockylinux:8.10@sha256:d4eb7e54a7d6ca9b6409975c94fea6f03b351f9da7806808601f548b2a881d5b
docker tag docker.io/library/rockylinux:8.10@sha256:d4eb7e54a7d6ca9b6409975c94fea6f03b351f9da7806808601f548b2a881d5b \
    registry.example.internal/rockylinux:8.10
docker push registry.example.internal/rockylinux:8.10
```

**Pin the digest that your registry reports.** It can differ from the public one: Docker 26.1, for example, wrote
the manifest in its own format and so gave it a new digest. `docker push` prints the digest on its last line, and
this shows it again, as `Digest:`:

```bash
docker buildx imagetools inspect registry.example.internal/rockylinux:8.10
```

## Get the AFL++ source

The build image and qa-native compile AFL++ from one source archive. On a connected machine, download it into a
directory of its own, under the name `aflpp.tar.gz`. The commit is in both recipes, and the build checks the SHA-256:

```bash
mkdir -p "$HOME/aflpp-source"
commit=$(sed -n 's/^ARG AFLPP_COMMIT=//p' images/fuzzing/Dockerfile.rocky8)
curl -fL -o "$HOME/aflpp-source/aflpp.tar.gz" "https://github.com/AFLplusplus/AFLplusplus/archive/$commit.tar.gz"
```

Without `--build-context aflpp-source`, both builds download it from GitHub.

## Rebuild the build image

From the source snapshot:

```bash
base=registry.example.internal/rockylinux:8.10@sha256:<digest>
image=registry.example.internal/spt/native-rocky8:$(date -u +%Y%m%d)
docker pull "$base"
docker build --no-cache --build-arg ROCKY_IMAGE="$base" --build-context site-repos="$HOME/site-repos" \
    --build-context aflpp-source="$HOME/aflpp-source" \
    --file images/c-cpp-analysis/Dockerfile.rocky8 --tag "$image" .
docker push "$image"
docker image inspect --format '{{index .RepoDigests 0}}' "$image"
```

The last line prints the reference with the digest, `registry.example.internal/spt/native-rocky8@sha256:...`.
Use it as `NATIVE_IMAGE` below, and run the [receiving checks](native-ci.md#start-with-a-delivery) on it.

The image records what it was built from:

```bash
docker run --rm --network=none --entrypoint cat "$image" \
    /opt/spt/native-base.txt /opt/spt/native-repos.txt /opt/spt/native-rpms.txt
```

- `native-base.txt` is the `ROCKY_IMAGE` that the build was given. It names a digest only if you pinned one.
  The engine checks that the base matches a pinned digest when it fetches it.
- `native-repos.txt` has one line for each repository: its id and URL. It describes the build image's own dnf run:
  a project image keeps it unchanged.
- `native-rpms.txt` is the [package list](package-list.md).

## Check for updates against the mirror

CI checks the public mirrors. Run the same check against the site's mirror, with the repository files mounted:

```bash
docker run --rm --user 0:0 --entrypoint dnf -v "$HOME/site-repos:/run/site-repos:ro" "$image" \
    --setopt=reposdir=/run/site-repos --quiet check-update
```

It lists the packages that the mirror has newer versions of. Exit code 100 means that there is at least one: rebuild.
0 means that the image is current with the mirror. The same command works on a project image.

## Build a project image on top

In your copy of the [project image template](../../examples/native-project-image/Dockerfile):

```bash
docker build --no-cache --build-arg NATIVE_IMAGE=registry.example.internal/spt/native-rocky8@sha256:<digest> \
    --build-context site-repos="$HOME/site-repos" --build-context wheels=/path/to/wheels \
    -t registry.example.internal/team/project-build:$(date -u +%Y%m%d) .
```

The template takes the site's repository files like the build image does. It reads Python tools from the
`wheels` directory, see below. Push the result and pin its digest in your CI as well.

### Add a tool from the mirror

Add the package to the `dnf` list in the last stage of the template. To see which versions the mirror has:

```bash
docker run --rm --user 0:0 --entrypoint dnf -v "$HOME/site-repos:/run/site-repos:ro" "$image" \
    --setopt=reposdir=/run/site-repos --quiet list --showduplicates unzip
```

Without a version, dnf installs the newest. To pin one, write `name-version-release`, for example
`unzip-6.0-47.el8_10`. `name-version`, such as `unzip-6.0`, takes the newest release of that version. A pinned
package stays at that version in every rebuild, also when the mirror has a fix: `check-update` then lists it.

### Swap a static library

Follow the [notes on static libraries](native-build.md#static-libraries). Both routes need no network.

- **A prebuilt `.a`:** replace the file, print its checksum with `sha256sum vendor/lib/libvendorsum.a`, and write the
  new value as `VENDOR_SHA256` in the template. A wrong checksum stops the image build.
- **From source:** replace the library's sources in the build context and build the image again. Each preset
  compiles it again.

Update your [list of static libraries](package-list.md#keep-a-list-of-the-static-libraries): no package list shows them.

### Add Python tools from local wheels

`tools.txt` names each package with its SHA-256, dependencies included. `sha256sum FILE` prints the hash of a wheel:
write it as `--hash=sha256:<hash>`.
The wheels must suit CPython 3.12 on Linux x86-64. On a connected machine, pip in the build image fetches the right
ones:

```bash
mkdir wheels && cp tools.txt wheels/
docker run --rm --init --user "$(id -u):$(id -g)" -v "$PWD/wheels:$PWD/wheels" -w "$PWD/wheels" "$image" \
    build -- bash -c 'python3.12 -m venv /tmp/pip && /tmp/pip/bin/pip download --only-binary=:all: \
    --require-hashes -r tools.txt -d . && rm tools.txt'
```

With `--build-context wheels=wheels`, pip installs only from that directory and still checks every hash.

## Rebuild every month

1. Update the mirror, then run the [update check](#check-for-updates-against-the-mirror) on the current image.
2. Rebuild the build image with `--no-cache`. A cached build reuses the packages of the earlier one.
3. Compare the package lists of the two builds, as in [Compare two builds](package-list.md#compare-two-builds):
   `diff previous/native-rpms.txt native-rpms.txt`.
4. Push the image and pin its new digest. Rebuild the project images on it, also with `--no-cache`.
5. Run the receiving checks, and keep the previous digest to roll back.

## What still needs the internet

For the build image and a project image, nothing, once the mirror, the registry, the AFL++ archive and a wheel
directory hold the inputs. New Rocky fixes reach the image only
through the mirror, and new Python tools only through the wheel directory. The qualification script's
`--offline-rebuild` check, and the project image check without `--skip-project-image`, fetch their inputs from the
public repositories and PyPI.

## What is tested

The [Native qualification workflow](../../.github/workflows/native-qualification.yml) runs
`python scripts/qualify_native_build.py --engine docker --offline-rebuild "$image"`. It places exactly the
image's packages, with their module metadata, in a local `file://` repository, and then:

- rebuilds the build image with `--network=none`, from the base under a local name, and requires the same
  `native-rpms.txt` and the Rocky key, although the repository file says `gpgcheck=0`. The AFL++ source comes from a
  local directory. A small [fuzz build](fuzz-build.md) then compiles in the rebuilt image;
- builds the example project image on it the same way, with wheels from a local directory;
- searches every file of every layer, the history and the configuration of both images for a user name, a password
  and a second, unused repository in the site's files, and for a CA file beside them that no repository uses. Only the
  local path may appear, in `native-repos.txt`;
- builds both again with network access, but with a package that the public mirrors have and the local repository
  lacks or excludes. Both builds must stop with `Unable to find a match`: the public mirrors were not used.

By hand, rootful Podman 4.9 in a privileged container built the build image the same way, with `--network=none`, and
gave the same package list. Not tested: a real mirror over HTTPS with a CA file or a password, a push to and pull from
a local registry, rootless Podman, the project image with Podman, and SELinux in enforcing mode.
