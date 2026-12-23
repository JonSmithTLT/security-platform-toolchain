# tools-base

Rocky Linux 8.10 base for the tool images. It has the same commands, shared
files, user and entrypoint as [`base`](../base/README.md), which is Ubuntu.
Images move to it one at a time by using it as their `BASE_IMAGE`: so far
`secrets`, `osv-scanner` and `image-scanner`.

## Contents

| Item | Notes |
|---|---|
| Rocky Linux 8.10 | Pinned by digest, with Rocky's current fixes installed during the build |
| `python3` and `python3.12`, with pip | Rocky's own Python 3.12 |
| `git` | From `git-core`: git without its Perl commands |
| `jq`, `curl`, `find`, `tar` | From Rocky's repositories |
| `tini` | Release binary, pinned by checksum. Rocky's own repositories do not have it |
| `jsonschema` | Pinned with hashes in [`requirements.txt`](requirements.txt) |
| `/usr/local/lib/spt/logging.sh` | Log helpers |
| `/usr/local/bin/entrypoint.sh` | Standard entrypoint |
| `/usr/local/bin/emit-job-report`, `emit-artifact-manifest` | Report commands |
| `/usr/local/share/spt/schemas/` | JSON schemas |
| `/opt/spt/tools-base-rpms.txt` | Every installed RPM |
| `/opt/spt/tools-base-repos.txt` | The repositories that dnf used |

Unlike `base`, it does not have `wget` or `unzip`. An image that needs another
package installs it with `dnf`.

Rocky's Python leaves `/usr/local` out of its path when it runs with `-I`, so
`python3 -I` does not find `jsonschema`. An image whose commands use `-I`
installs what they need in an environment of its own.

The image runs as `spt` (UID 1001, GID 1001).

## Build

```bash
make tools-base
```

To take the RPMs from your site's repository, call Docker from the repository
root and give it a folder with the `.repo` files. See
[Maintain the images offline](../../docs/tasks/offline-image-maintenance.md).

```bash
docker build --build-context site-repos="$HOME/site-repos" \
  -f images/tools-base/Dockerfile \
  -t registry.internal/security-platform/spt-tools-base:latest .
```

The build still downloads `tini` from GitHub and the six `jsonschema` wheels
from PyPI.
