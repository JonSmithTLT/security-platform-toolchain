# tools-base

To build on this image, start with [its page](../../docs/images/tools-base.md). This is
the reference for its recipe.

The one Rocky Linux 8.10 base of every SPT image. Two more recipes add what two images
share. You never run what they build:

| Recipe | Image | Adds | Used by |
|---|---|---|---|
| [`Dockerfile`](Dockerfile) | `spt-tools-base` | The [contents](#contents) below | Every image |
| [`Dockerfile.compilers`](Dockerfile.compilers) | `spt-compilers` | The compilers | `native-rocky8`, `qa-native` |
| [`Dockerfile.node`](Dockerfile.node) | `spt-node` | Node 22 and npm | `frontend-node-toolchain`, `frontend-browser` |

Docker stores and downloads a layer once, however many images start with it. So put a
package that two images need here, not in both recipes. The updated Rocky system is one
layer. An update on top of the pinned base would keep the old copy of each file in every image.

## Contents

| Item | Notes |
|---|---|
| Rocky Linux 8.10 | Pinned by digest, with Rocky's current fixes installed during the build |
| `python3` and `python3.12`, with pip | Rocky's own Python 3.12 |
| `git` | From `git-core`: git without its Perl commands |
| `jq`, `curl`, `find`, `tar` | From Rocky's repositories |
| `tini` | Release binary, pinned by checksum. Rocky's own repositories do not have it |
| `jsonschema` | Pinned with hashes in [`requirements.txt`](requirements.txt) |
| `/usr/lib64/libnss_spt.so.2` | A [name for the user](../../docs/tasks/native-build.md#the-name-of-your-user) that runs the image, from [`own-name.c`](own-name.c). The Ghidra image takes it out of `/etc/nsswitch.conf`, because Ghidra opens a project only for the user name that made it |
| `/usr/local/bin/spt-packages` | [Installs Rocky packages](#install-packages-in-a-recipe) in a recipe |
| `/usr/local/lib/spt/logging.sh` | Log helpers |
| `/usr/local/bin/entrypoint.sh` | Standard entrypoint |
| `/usr/local/bin/emit-job-report`, `emit-artifact-manifest` | Report commands |
| `/usr/local/share/spt/schemas/` | JSON schemas |
| `/opt/spt/tools-base-rpms.txt` | Every installed RPM |
| `/opt/spt/tools-base-repos.txt` | The repositories that dnf used |

It does not have `wget` or `unzip`.

Rocky's Python leaves `/usr/local` out of its path when it runs with `-I`, so
`python3 -I` does not find `jsonschema`. An image whose commands use `-I`
installs what they need in an environment of its own.

The image runs as `spt` (UID 1001, GID 1001). It declares no volume, because an image
that starts from it could not take that away.

## Install packages in a recipe

Every recipe here installs its Rocky packages with one command:

```dockerfile
FROM scratch AS site-repos

FROM registry.internal/security-platform/spt-tools-base:latest
USER root
RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
    spt-packages install my-tool --enablerepo=powertools socat
USER spt
```

It installs the fixes that came out since the base was built, then the packages. It writes
`/opt/spt/my-tool-rpms.txt`, every RPM of the image, and `/opt/spt/my-tool-repos.txt`, the
repositories that dnf used. The two mounts let a build take
[your site's repositories](../../docs/tasks/offline-image-maintenance.md) instead of the public
mirrors, without leaving them in the image.

## Build

```bash
make tools-base
```

Make builds it, and `spt-compilers` or `spt-node`, before an image that needs them.

To take the RPMs from your site's repository, give Make a folder with the
`.repo` files. See
[Maintain the images offline](../../docs/tasks/offline-image-maintenance.md).

```bash
make tools-base SITE_REPOS="$HOME/site-repos"
```

Give `SITE_REPOS` to every Make command that builds an image, such as `make search`.
Make builds the base again first, and without `SITE_REPOS` it uses the public mirrors.

The build still downloads `tini` from GitHub and the six `jsonschema` wheels
from PyPI.
