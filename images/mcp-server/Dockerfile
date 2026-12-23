# syntax=docker/dockerfile:1
# images/mcp-server/Dockerfile
# SPT's own MCP servers over HTTP. One image, one container per server: mcp-servers/compose.yml picks the command.

ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT MCP servers over HTTP"

USER root

# A venv, because Rocky's Python ignores /usr/local with -I.
COPY images/mcp-server/requirements.txt /tmp/requirements.txt
RUN python3.12 -m venv /opt/spt/mcp \
    && /opt/spt/mcp/bin/python -m pip install --no-cache-dir --disable-pip-version-check \
        --require-hashes --only-binary=:all: --no-deps -r /tmp/requirements.txt \
    && /opt/spt/mcp/bin/python -m pip --disable-pip-version-check check \
    && rm -f /tmp/requirements.txt

COPY commands/mcp_http.py commands/source_git.py commands/source_http.py commands/source_mcp.py \
     commands/source_search.py /opt/spt/app/commands/
RUN chmod -R u=rwX,go=rX /opt/spt/app /opt/spt/mcp

USER spt
WORKDIR /opt/spt/app
EXPOSE 8000

# tini stays process 1. When the server exits, tini exits with it, and Docker starts the container again.
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/spt/mcp/bin/python", "-E", "-s", "-B", "-m"]
CMD ["commands.source_http"]
