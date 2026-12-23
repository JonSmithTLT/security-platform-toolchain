# images/python-wheelhouse-py312/Dockerfile
# Frozen CPython 3.12 Linux x86_64 wheelhouse artifact image.
# This is a data carrier, not a runtime base image.
# Extract wheels with:
#   id=$(docker create spt-python-wheelhouse-py312:TAG)
#   docker cp "${id}:/wheelhouse/." ./local-wheels/
#   docker rm "${id}"

FROM busybox

LABEL org.opencontainers.image.description="SPT frozen CPython 3.12 Linux x86_64 wheelhouse artifact"

COPY data-bundles/sources/python-wheels/py312/ /wheelhouse/py312/
COPY requirements/py312/                       /requirements/py312/

CMD ["find", "/wheelhouse/py312", "-name", "*.whl"]
