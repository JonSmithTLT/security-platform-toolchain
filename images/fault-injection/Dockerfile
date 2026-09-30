# images/fault-injection/Dockerfile
# libfiu runtime libraries and pyfiu wheel carrier image.
# This is a data carrier, not a runtime base image.
# Extract artifacts with:
#   id=$(docker create spt-fault-injection:TAG)
#   docker cp "${id}:/fault-injection/." ./local-fault-injection/
#   docker rm "${id}"

FROM busybox

LABEL org.opencontainers.image.description="SPT libfiu runtime libraries and pyfiu wheel artifact"

COPY data-bundles/sources/fault-injection/ /fault-injection/

CMD ["find", "/fault-injection", "-type", "f", "-print"]
