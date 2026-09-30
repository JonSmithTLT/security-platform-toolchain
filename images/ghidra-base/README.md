# ghidra-base

Shared Ghidra runtime base used by `ghidra-exporter` and `ghidra-mcp`.
This image exists to avoid downloading and storing Ghidra twice.

## Included tooling

`ghidra-base` includes Ghidra plus analyst extensions and diffing tools that
are useful across exporter and interactive workflows:

| Tool | Status | Notes |
| --- | --- | --- |
| Ghidrathon | Installed | CPython 3 scripting bridge for Ghidra, configured against the image Python. |
| CERT Kaiju | Installed | Ghidra `12.0.4` extension for CERT binary analysis utilities. |
| BinDiff | Installed | Standalone Google BinDiff 8 package, including `bindiff` and `binexport2dump`. |
| BinExport | Staged | Latest official Ghidra extension bundle targets Ghidra `11.0.3`; staged under `/opt/ghidra-extension-bundles/binexport`. |
| ret-sync | Staged | Source, GDB sync helper, and latest bundled Ghidra `11.4.2` extension are staged under `/opt/ret-sync` and `/opt/ghidra-extension-bundles/ret-sync`. |

Use `spt-ghidra-extensions` to list installed extensions and staged
compatibility bundles in the image.

BinExport and ret-sync are intentionally not force-installed into the Ghidra
`12.0.4` extension directory until upstream publishes or validates matching
Ghidra 12 extension artifacts.
