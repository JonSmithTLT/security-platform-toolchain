# sbom

Generates a **Software Bill of Materials** using [Syft](https://github.com/anchore/syft).

To find package versions in the build image, or what changed between two
builds, start with [List the packages in a build image](../../docs/tasks/package-list.md).
The image's own `native-rpms.txt` often answers that without this image.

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
  registry.internal/security-platform/spt-sbom:latest
```

An image name such as `alpine:3.19` needs a registry or a Docker socket.
Offline it fails: `job-report.json` has `"status": "failure"` and an empty
`component_count` (`""`), and the SBOM file is empty.

## Read the result, not the exit code

- The wrapper exits 0 even when Syft fails. Check `status` in `job-report.json`.
- `component_count` is counted only for `cyclonedx-json`. With any other
  format it is 0, although the file is complete.
- A static library, or a shared library built from one, lists no packages and
  still gives `"status": "success"` with 0 components. Keep a
  [hand-kept list](../../docs/tasks/package-list.md#keep-a-list-of-the-static-libraries)
  of such libraries.
