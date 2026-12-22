# Python wheelhouse

The wheelhouse holds the wheels of 25 package groups for CPython 3.12 on
Linux x86-64 with glibc 2.28 or newer, such as Rocky Linux 8. The image
`spt-python-wheelhouse-py312` only carries files. Its
[README](../images/python-wheelhouse-py312/README.md) lists the groups and
shows how to extract and install them.

To send only the reporting, security research or RAG wheels, use the smaller
[wheel components](tasks/wheel-components.md). They are still for CPython 3.11.

## Build and check

Use a connected Linux x86-64 host with Docker.

```bash
make python-wheelhouse-fetch
make python-wheelhouse-image
make python-wheelhouse-verify
make python-wheelhouse-smoke
```

| Step | What it does |
|---|---|
| `fetch` | Downloads the wheels that [`requirements/py312-wheels.sha256`](../requirements/py312-wheels.sha256) names, with their hashes, into `data-bundles/sources/python-wheels/py312`. It changes no lock. If one group fails, the run fails and the old wheels stay. |
| `image` | Builds the image. It first runs the `verify` check. If a file is missing, changed or not approved, it names the file and fetches again. |
| `verify` | Compares the names and hashes of all files with the checksum file of this checkout. It names each wrong file. An extra file fails too, because pip could install it in place of an approved wheel. |
| `smoke` | Runs the same check on the files in the image. Then it installs each group without a network in the pinned `python:3.12-slim` image and imports its packages. If one group fails, the smoke fails. |

A second fetch with the same locks copies the wheels from the
[artifact cache](../scripts/artifact-cache.sh) and compares them with the
checksum file again. Set `FORCE_FETCH=1` to download them. Every fetch replaces
the whole `py312` folder, so do not keep your own files there.

To change a package, follow
[refresh the Python wheel locks](dependencies.md#refresh-the-python-wheel-locks).
Then run the four steps above.

## System libraries

Wheels do not hold every library that a package needs. The smoke prints
`[SKIP]` and the name of the library when its container has none.

| Package | Install on the target |
|---|---|
| `python-magic` | libmagic and its database |
| `weasyprint` | Pango and GObject |
| `pyshark` | `tshark`. The import works without it |

## Left out

`orjson` is not in the wheelhouse, because every release has open advisories.
See [the replacement](../MIGRATING-1.0.md#python-312).

The groups for CPython 3.11 also left out `hexdump`, `ropper`,
`keystone-engine`, `watchdog` and `python-jenkins`, because these or their
dependencies had no usable wheel. They are still left out. Nobody has checked
them again for CPython 3.12.
