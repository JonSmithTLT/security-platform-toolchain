# images/linux-tools/Dockerfile
# Portable staticx-bundled Linux analysis tool binary carrier image.
# This is a data carrier, not a runtime base image.
# Extract binaries with:
#   id=$(docker create spt-linux-tools:TAG)
#   docker cp "${id}:/linux-tools/." ./local-linux-tools/
#   docker rm "${id}"

FROM busybox

LABEL org.opencontainers.image.description="SPT portable staticx-bundled Linux analysis tool binaries artifact"

COPY data-bundles/sources/linux-tools/ /linux-tools/

CMD ["find", "/linux-tools", "-type", "f", "-name", "*", "-print"]
