# images/search/Dockerfile
# SPT's search servers for agents, with Python 3.12 and the core-python packages, on the Rocky Linux 8 tools base.
# mcp-servers/compose.yml runs one container per server.
#
# The packages come from a folder of wheels, given with --build-context wheels=DIR, and never from the network.
# requirements/py312-wheels.sha256 names every wheel and its checksum. Any copy of the core-python wheels works:
# one that "make search" fetched, or the wheels of a testing pack.

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest

FROM scratch AS wheels

FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT search servers over HTTP"

USER root

# Rocky's Python leaves /usr/local out of its path when it runs with -I. An environment of its own is found with and
# without -I, and leaves the base's packages alone.
ENV VIRTUAL_ENV=/opt/spt/python \
    PATH=/opt/spt/python/bin:$PATH

COPY requirements/py312-wheels.sha256 requirements/py312/core-python.lock /usr/local/share/spt/search/
RUN --mount=type=bind,from=wheels,target=/run/wheels \
    --network=none \
    set -eu; \
    sums=$(sed -n 's|^\([0-9a-f]\{64\}  \)core-python/|\1|p' /usr/local/share/spt/search/py312-wheels.sha256); \
    cd /run/wheels; \
    set -- *.whl; \
    if ! { test "$#" -eq "$(printf '%s\n' "$sums" | wc -l)" && printf '%s\n' "$sums" | sha256sum --strict --quiet --check -; }; \
    then echo "These are not the wheels that requirements/py312-wheels.sha256 names. Fetch them again." >&2; exit 1; fi; \
    python3.12 -m venv "$VIRTUAL_ENV"; \
    python3 -I -m pip --isolated --disable-pip-version-check --no-cache-dir install \
        --no-index --no-deps --only-binary=:all: --find-links=/run/wheels -r /usr/local/share/spt/search/core-python.lock; \
    python3 -I -m pip --isolated --disable-pip-version-check check

COPY commands/answer.py commands/command_help.py commands/index_owner.py commands/mcp_http.py commands/program_search.py commands/search_files.py commands/search_http.py \
     commands/search_index.py commands/search_jobs.py commands/search_links.py commands/search_text.py commands/server_state.py commands/source_answer.py commands/source_c.py commands/source_changes.py commands/source_git.py commands/source_history.py commands/source_http.py commands/source_version.py \
     commands/source_index.py commands/source_mcp.py commands/source_read.py commands/source_search.py commands/source_trace.py \
     /opt/spt/app/commands/
COPY commands/ghidra_reader/eh_frame.py commands/ghidra_reader/elf_symbols.py commands/ghidra_reader/export_check.py \
     commands/ghidra_reader/export_source.py commands/ghidra_reader/trust.py /opt/spt/app/commands/ghidra_reader/
RUN chmod -R u=rwX,go=rX /opt/spt/app /usr/local/share/spt/search

VOLUME ["/artifacts"]
USER spt
WORKDIR /opt/spt/app
EXPOSE 8000

CMD ["python3", "-E", "-s", "-B", "-m", "commands.source_http"]
