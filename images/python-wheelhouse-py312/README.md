# python-wheelhouse-py312

Frozen CPython 3.12 Linux x86_64 wheelhouse artifact for the offline security
platform toolchain.

This is a **dependency artifact image**, not a runtime base image. It carries
pre-built wheels, pinned lock files, SHA256SUMS, and a manifest. Tool images
copy only the wheel groups they need.

The [wheelhouse guide](../../docs/python-wheelhouse.md) explains the build,
the checks and the system libraries that some packages need.

For a smaller transfer of the reporting, security research or RAG wheels, use
the [wheel components](../../docs/tasks/wheel-components.md). They and the
[offline Python parent](../../docs/tasks/offline-python-runtime.md) are still
for CPython 3.11, so do not mix them with these wheels.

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

Size: 672 wheel files, about 736 MB.

## Build

```bash
make python-wheelhouse-fetch   # download the approved wheels into data-bundles/sources/
make python-wheelhouse-image   # build the carrier image
make python-wheelhouse-verify  # compare the wheels with the committed checksum file
make python-wheelhouse-smoke   # install and import every group offline
```

## Extract to internal PyPI

```bash
id=$(docker create "$REGISTRY/spt-python-wheelhouse-py312:$TAG")
docker cp "${id}:/wheelhouse/py312/." ./extracted-wheels/
docker rm "${id}"
# upload to your PyPI:
twine upload --repository-url "$INTERNAL_PYPI_URL" extracted-wheels/**/*.whl
```

## Offline install in tool images

```dockerfile
COPY --from=spt-python-wheelhouse-py312:$TAG /wheelhouse/py312/core-python/ /opt/wheels/core-python/
COPY --from=spt-python-wheelhouse-py312:$TAG /requirements/py312/core-python.lock /opt/wheels/
RUN pip install --no-index --find-links /opt/wheels/core-python/ -r /opt/wheels/core-python.lock
```

## Design contract

- Target: CPython 3.12, Linux x86-64, glibc 2.28 or newer (Rocky Linux 8 and later)
- Every wheel is named with its SHA-256 in `requirements/py312-wheels.sha256`.
  `SHA256SUMS` in the image is the same file
- Accepted ABI tags: `cp312`, `abi3` and pure Python wheels
- [`scripts/lock_wheels.py`](../../scripts/lock_wheels.py) writes the locks. A
  fetch never changes them
- Every group must download, install and import
- Heavy ML packages (torch, transformers, faiss, sentence-transformers) are left out
