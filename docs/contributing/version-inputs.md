# Review Ghidra version inputs

For an isolated new pairing, use the [reader candidate profile](ghidra-reader.md).
The instructions below cover the existing base, exporter and MCP build targets.

The Ghidra image maintainer owns [the version record](../../catalog/versions/ghidra.json).
Review its release number, archive date, Java major, MCP repository and MCP
revision together. The existing build files still supply their own defaults so
direct Docker, Make and Compose invocations keep working. The
[repository check](../../tests/test_ghidra_inputs.py) compares those declarations
with the record on each pull request.

## Change a release

1. Verify the Ghidra release and its exact archive filename upstream. Copy the
   eight digits after `PUBLIC_` into `GHIDRA_DATE`. Check the required Java
   major and choose a compatible MCP revision from the reviewed repository.
2. Update the record, [Make defaults and build arguments](../../Makefile) and
   [Compose service arguments](../../docker-compose.yml) in the same change.
   Keep per-build overrides available. A dependency bot proposal touching one
   value is a starting point for this review.
3. Match the [base Dockerfile](../../images/ghidra-base/Dockerfile) to the version
   and date, including the URL template. Match the
   [MCP Dockerfile](../../images/ghidra-mcp/Dockerfile) to
   the version, repository and revision. Follow the revision through the
   environment assignment and Git fetch. Check the OpenJDK package in each.
   The [exporter](../../images/ghidra-exporter/Dockerfile) inherits the base.
4. In the [CI Python environment](../ci.md), run
   `python -m pytest -q tests/test_ghidra_inputs.py`. The cases check the
   current declarations and intentionally mismatched copies in memory.
5. Before release, verify downloaded digests and the resolved MCP commit,
   rebuild both child images against the same base, and record a successful
   offline export and reader operation on a known fixture.

The check reads source files only. It expects literal Make defaults and
single-line build recipes, two-space Compose blocks and one OpenJDK package
on its own line per installing Dockerfile. Update the checks alongside
a change in declaration style. Runtime overrides, download integrity, Java
tool availability and compatibility require separate verification.
