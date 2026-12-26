# Change the headless reader under test

The [candidate profile](../../catalog/versions/ghidra-reader.json) selects
one Linux x86-64 build. The profile is a set of inputs, and a passing
input check is the first step in qualifying it.

## Try a different version

If you only want another Ghidra in the image you have, use
[`spt replace-ghidra`](../tasks/ghidra-replace.md). This page is about changing the
version that SPT itself ships.

Work from the source root on Linux x86-64 with CPython 3.12 and pip. Choose
a fresh directory outside the checkout. In the same Bash session run

```bash
trial=$(mktemp -d)
cp catalog/versions/ghidra-reader.json "$trial/candidate.json"
python3.12 -m commands.ghidra_reader.profile --profile "$trial/candidate.json" plan
```

Edit the copy. Use versions and SHA-256 values verified against the upstream
releases. The profile digest changes with the selected inputs.

| Change | Edit in the candidate | What may need to move with it |
|---|---|---|
| Ghidra | `ghidra.version`, `date` from the public archive name and `sha256` | An extension built for that exact release, the matching bridge and a suitable JDK |
| Java | `temurin.version` including the build after `+` and `sha256` | Nothing else when the new full JDK meets Ghidra's minimum, compiler and optional maximum requirements and passes the runtime checks |
| MCP | `mcp.version`, `extension_sha256` and `jar_sha256` | A new `requirements/ghidra/cp312/bridge-<version>.lock` with one exact hash per wheel, including the bridge, and `python.lock_sha256` for the LF file. A package it shares with `.github/ci/requirements.txt` keeps the same version and hash there, and the fast checks enforce it. |
| Python | `python.version` and the `python.image` digest, of the [multi-platform index](../dependencies.md#update-the-rocky-base) | Retest every native import. Another Python version also needs a lock with wheels for it. |

The current [resolver](../../commands/ghidra_reader/profile.py) supports
the public Ghidra archive, the Temurin Linux x64 HotSpot JDK tarball and
Bethington's paired ZIP and wheel layout. A new distributor, archive layout
or protocol needs a reviewed adapter. Source releases and third-party
extensions are outside this profile.

## Acquire once, verify offline

Review the new URLs and hashes printed by `plan`. Only `fetch` contacts the
network. It writes a new directory, verifies the archive and wheel digests
and checks release metadata before handing it off. Acquire the selected
Python base by its printed digest separately with the container engine.

```bash
reader=(python3.12 -m commands.ghidra_reader.profile --profile "$trial/candidate.json")
"${reader[@]}" plan
"${reader[@]}" fetch "$trial/assets"
"${reader[@]}" check "$trial/assets"
```

For an existing offline copy, run just `check` on the directory containing
the three named archives and `wheels/`. The latter must contain exactly the
selected Python wheels. A mismatch exits nonzero. Keep the prior directory
intact and correct the candidate or replace the incorrect input from a
verified source. Avoid editing checksums to match an unexplained file.

## Acceptance before switching

1. Record the candidate profile digest, target server version and test
   fixture. Review [the fast checks](../../tests/test_reader_profile.py).
2. [Build and check the candidate](../tasks/ghidra-reader.md) with the exact selected base. Verify the
   running Java compiler, bridge, extension, Python and native dependencies.
   The [Docker qualification job](../ci.md#reader-qualification) uses the
   checked-in profile. Test a private candidate separately. Verify ownership
   and reuse with the [receiving user's engine](../tasks/linux-container-access.md).
3. Against a disposable authorized server, open a named saved program
   read-only with analysis disabled. Verify its revision, an annotation
   absent from the original file, [structured results and page boundaries](ghidra-results.md)
   and a second open program.
   Repeat from a clean transferred image. A compatible compiler alone cannot
   establish client and server compatibility.
4. Record the tested image digest and results. Promote the reviewed profile
   only after these checks pass. Keep the previous profile, inputs and
   image digest together for rollback. Never upgrade a shared server as
   part of testing a reader.
