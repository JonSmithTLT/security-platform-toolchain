# run-sbom

A command of the [scanners image](../README.md). Generates a **Software Bill of Materials** using [Syft](https://github.com/anchore/syft).

To find package versions in the build image, or what changed between two
builds, start with [List the packages in a build image](../../../docs/tasks/package-list.md).
The build image's own `native-rpms.txt` often answers that without a scan.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `TARGET_REPO` | `/workspace` | Directory, saved image (`docker-archive:/path/image.tar`) or image name to scan |
| `SBOM_FORMAT` | `cyclonedx-json` | Output format (`cyclonedx-json`, `cyclonedx-xml`, `spdx-json`, `spdx-tag-value`). Other Syft formats, such as `syft-json` and `syft-table`, are written to `sbom.<format>`. |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

## Outputs

```
$ARTIFACTS_DIR/
├── job-report.json
├── logs/sbom.log
├── results/sbom/
│   ├── tool-result.json   # always zero findings
│   └── raw/sbom.<format>  # a copy of the SBOM
└── sbom/
    └── sbom.<format>    # e.g. sbom.cyclonedx.json
```

## Scanning a saved image

Offline, scan the archive that `docker save` wrote. Mount its directory:

```bash
mkdir -p artifacts
docker run --rm --network=none --user "$(id -u):$(id -g)" \
  -v "$PWD:/target:ro" \
  -v "$PWD/artifacts:/artifacts" \
  -e TARGET_REPO=docker-archive:/target/native.tar \
  registry.internal/security-platform/spt-scanners:latest run-sbom
```

An image name such as `alpine:3.19` needs a registry or a Docker socket.
Offline it exits 20.

## Exit codes

| Code | `status` in the job report | Meaning |
|------|---------------------|---------|
| `0` | `ok` or `partial` | Syft wrote the list. |
| `30` | `partial` | Syft wrote the list, but [not everything could be read](../README.md#what-a-scan-could-not-read). `results/sbom/not-scanned.jsonl` names what is missing. |
| `20` | `error` | No list. `error.message` says why, and the full output is in `logs/sbom.log`. |

`partial` means that something may be missing, and `gaps` names it: a warning of Syft itself (`TOOL_WARNED`), or
a `.syft.yaml` in the folder that Syft runs in, normally the target (`SETTINGS_IN_TARGET`). Syft applies that
file, and it can leave packages out. The job report has the same code in `data.job.exit_code`. In v0.1.2 the command exited 0
also when Syft failed.

It also exits 20 when the target folder is empty, as when nothing is mounted.

It exits 30 when the folder holds a file or folder that the user cannot read, or
a package file, such as a `.jar` or a lockfile, that Syft does not understand. The
list has everything else. Syft does not say when a `.jar` inside another `.jar` is
damaged, or when a `.jar` has no name and version in it.

It exits 30 too when the target holds a `.whl`, `.tar.gz` or other archive. Syft
does not open those, and looks only for `.jar` files in a `.zip`. The result names
[each](../README.md#what-a-scan-could-not-read) (`ARCHIVE_NOT_OPENED`), unless it came with an installed Linux package, which is in the
list itself. Unpack such a file to list what it holds, or leave it out with
[`.spt-scan-exclude`](../README.md#leave-files-out-on-purpose).

- `data.component_count` is in the job report only for `cyclonedx-json`. It counts what is in the list: the packages,
  and also each lock file that Syft read them from.
- Syft says nothing about a lock file that it cannot read, such as a damaged `package-lock.json`. Its
  packages are then missing without a gap.
- A static library, or a shared library built from one, lists no packages and
  still gives `"status": "ok"` with 0 components. Keep a
  [hand-kept list](../../../docs/tasks/package-list.md#keep-a-list-of-the-static-libraries)
  of such libraries.
