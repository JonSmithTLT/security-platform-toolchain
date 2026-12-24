# Security notes

SPT builds security tools for machines without internet. This page says what in
it can trigger an alarm, and how to handle it.

## The vulnerability databases

Antivirus, EDR, DLP and mail filters can report the Grype and OSV databases.
They hold public advisories, and those can contain:

- proof-of-concept strings and exploit commands
- webshell snippets and names of malware families
- suspicious file names, hashes, domains and URLs

This is normal for such data. The databases hold no live malware, no real
credentials and nothing of yours.

They are the only part of SPT that you may need an approval for. The
[testing pack](docs/tasks/testing-pack.md#the-part-that-needs-approval) keeps
them in a folder of their own, so you can leave them out. Then
`run-image-scanner` and `run-osv-scanner` do not work, and everything else does.

## Test files

Some tests contain made-up secrets and programs with planted bugs, so that the
scanners and fuzzers have something to find. They are small, and their guides
say so.

## Handling

- Keep generated packs, images and databases out of Git.
- Check the checksum of a pack before you load it. Get the checksum another way
  than the pack itself. Images are not signed.
- Never add live malware, real secrets or data of a customer to this repository.
- Results can contain paths, code and crash inputs of your project. Keep them
  where the project may be.
