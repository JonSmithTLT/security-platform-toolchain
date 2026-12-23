# Python package archive

SPT's Python packages are one folder of wheels: 25 package groups for
CPython 3.12 on Linux x86-64 with glibc 2.28 or newer, such as Rocky Linux 8.
[`requirements/py312-wheels.sha256`](../requirements/py312-wheels.sha256)
names every wheel with its SHA-256, and the locks next to it name every
version. There is no image for them. You check the folder, pack it into one
archive, and unpack it where you need it.

The [`spt-search` image](../images/search/README.md) is built from the
`core-python` group. To send only the reporting, security research or RAG
wheels, use the smaller [wheel components](tasks/wheel-components.md). They
hold the same files.

## Fetch, check and pack

Use a connected Linux x86-64 host with CPython 3.12 and pip. Only the smoke
needs Docker, and the image that `make tools-base` builds.

```bash
make python-wheelhouse-fetch
make python-wheelhouse-verify
make tools-base
make python-wheelhouse-smoke
make python-wheelhouse-archive
```

| Step | What it does |
|---|---|
| `fetch` | Downloads the wheels that the checksum file names into `data-bundles/sources/python-wheels/py312`. It changes no lock. If one group fails, the run fails and the old wheels stay. |
| `verify` | Compares the names and hashes of the wheels with the checksum file of this checkout. It names each wrong file. An extra file fails too, because pip could install it in place of an approved wheel. |
| `smoke` | Runs `verify`. Then it installs each group without a network in the Rocky Linux 8 image `spt-tools-base` and imports its packages. If one group fails, the smoke fails. |
| `archive` | Runs `verify`. Then it writes `data-bundles/out/spt-python-wheels-py312.tar` and a `.sha256` file next to it. It holds the wheels and their checksum file, and the same wheels always give the same bytes. |

A second fetch with the same locks copies the wheels from the
[artifact cache](../scripts/artifact-cache.sh) and compares them with the
checksum file again. Set `FORCE_FETCH=1` to download them. Every fetch replaces
the whole `py312` folder, so do not keep your own files there.

To change a package, follow
[refresh the Python wheel locks](dependencies.md#refresh-the-python-wheel-locks).
Then run the four steps above.

## Use the archive without a network

The archive is about 743 MB. Take the checkout and the archive's SHA-256 to
the offline host through a channel that you trust, not only on the drive with
the archive. The checksum file in the checkout decides which wheels are right.

```bash
read -rp 'Trusted SHA-256 of the archive > ' digest
printf '%s  spt-python-wheels-py312.tar\n' "$digest" | sha256sum --check -
mkdir -p data-bundles/sources/python-wheels
tar -xf spt-python-wheels-py312.tar -C data-bundles/sources/python-wheels
make python-wheelhouse-verify
```

Install one group in a new environment:

```bash
group=security-research-python
wheels=data-bundles/sources/python-wheels/py312
python3.12 -m venv "$HOME/spt-$group"
"$HOME/spt-$group/bin/python" -m pip install --no-index --no-deps \
    --find-links "$wheels/$group" -r "requirements/py312/$group.lock"
```

In a Dockerfile, mount the folder with `--build-context`, as the
[`spt-search` recipe](../images/search/Dockerfile) does. To put the wheels on
your own package index, upload them with `twine upload`.

## Groups

| Group | Purpose |
|---|---|
| `core-python` | Runtime utilities, HTTP, CLI, config |
| `api-future-fastapi` | FastAPI service layer (future migration) |
| `normalizers-reporting` | Output normalization, SARIF, CycloneDX, SPDX |
| `testing-dev` | pytest, ruff, mypy, hypothesis |
| `data-ingest-light` | SQLAlchemy, Alembic, SQLite, NetworkX |
| `rag-light` | BM25, tiktoken, NetworkX |
| `security-research-python` | cryptography, pyelftools, pefile, capstone, yara |
| `data-science-optional` | numpy, scipy, scikit-learn, pandas, pyarrow |
| `dependency-audit` | pip audit, SBOM, license, environment evidence helpers |
| `failure-log-analysis` | Logs, traceback, diff, fuzzy match, JSONPath parsing |
| `fuzzing-optional` | Hypothesis-adjacent fuzz/property test helpers |
| `large-artifact-compression` | DuckDB, Polars, compression, binary encodings |
| `ml-runtime-light` | onnxruntime (CPU) |
| `network-os-evidence` | OS/network evidence, ZeroMQ, LDAP, MQTT, packet helpers |
| `networking-protocol` | HTTP, async, DNS, SSH/serial, packet/protocol helpers |
| `profiling-debugging` | Profiling, memory, object graph, runtime debug helpers |
| `security-parsers` | File format, document, binary, XML/JSON parser helpers |
| `system-automation` | Subprocess, shell, host, and Docker CLI automation helpers |
| `static-analysis-python` | Python lint/type/security analysis helpers |
| `testing-evidence` | Rich pytest reports and rerun/random/repeat helpers |
| `testing-extended` | Parallel/retry/benchmark tests, mocks, fixtures, containers |
| `ci-integration` | CI/API integration, retries, progress, dotenv/keyring helpers |
| `packaging-build` | pip-tools, build, twine, hatch, auditwheel helpers |
| `reporting-extended` | Docs, Office/PDF, report rendering, rich output |
| `heavy-security-optional` | Native-heavy RE/security analysis packages |

The archive leaves out heavy ML packages such as torch, transformers and faiss.

## System libraries

Wheels do not hold every library that a package needs. The smoke prints
`[SKIP]` and the name of the library when its container has none.

| Package | Install on the target |
|---|---|
| `python-magic` | libmagic and its database |
| `weasyprint` | Pango and GObject |
| `pyshark` | `tshark`. The import works without it |

## Left out

`orjson` is not in the archive, because every release has open advisories.
See [the replacement](../MIGRATING-1.0.md#python-312).

The groups for CPython 3.11 also left out `hexdump`, `ropper`,
`keystone-engine`, `watchdog` and `python-jenkins`, because these or their
dependencies had no usable wheel. They are still left out. Nobody has checked
them again for CPython 3.12.
