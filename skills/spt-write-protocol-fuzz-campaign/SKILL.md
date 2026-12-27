---
name: spt-write-protocol-fuzz-campaign
description: Write or repair a campaign script for SPT's protocol fuzzer (qa-protocol) against a server that you are allowed to test, over TCP, UDP or TLS. Use when a protocol must be described, or when a campaign runs but its messages are dropped early. Skip fuzzing of files or single functions.
---

# Describe a protocol so that its messages get in

Most servers drop a message that is wrong in its first bytes. A campaign can then run for hours and test only that one check. So get one valid message accepted first, and change fields after that. Work with the person: they know the protocol, and they start the target.

Only test a program that the person owns or may test, in its own container or on this host.

## 1. Learn the format

Ask for the best source that exists, in this order: real traffic of one normal session, a client or a test that builds messages, the code that reads them, a document. Two sources that agree are better than one.

Write a short table for each message before any code: field, width, byte order, fixed or free, and what the reader checks. Look for these, because each one stops a message early:

- magic bytes, version and kind;
- a length, and whether it counts itself and the header;
- a checksum, and which bytes it covers;
- a number that the server gives out and wants back, a sequence number, or a login;
- the order of messages, and a greeting that the server sends first.

Ask about what you cannot see. Do not guess a checksum.

## 2. Get the valid messages accepted

Write the script with the normal value in every field. Start from `examples/qa/protocol/campaign_template.py`. For a frame with a length, a checksum and a session number, copy from [the framed example](references/framed_campaign.py). It runs against [this server](references/framed_server.py), also as `--target-script`.

Send the normal messages to the target and read the answers. Then send one with a wrong checksum or magic. **Go on only when the target treats the two differently.** If both get silence, look at the target's log or a counter, or ask the person how to see that a message was accepted.

## 3. Choose the fields

| Field | Write it as |
|---|---|
| Text or bytes with a length in front | `ctx.text(name, valid, length_bytes=2, endian=">")` |
| A number | `ctx.integer(name, width, valid, signed=False, endian=">")` |
| Outer length and checksum | A function as `encoder` of an `s_block`, so that they are right after each change |
| Magic, version, kind | `s_static`, or `s_group` with the values that the server knows |
| A number from the server | `ProtocolSessionReference`, set in a `callback` of `session.connect` |

- Do not use `s_size` with `s_string`: such a field is never empty, and its length is never wrong. SPT prints `CAMPAIGN WARNING` for it.
- Give every field a name. Findings and later jobs are compared by it.
- Keep the normal value valid. SPT sends it before each case and in its first checks.
- An inner text with a 2-byte length inside a frame with a 2-byte length loses its longest cases, because the frame cannot hold them. Say so in the result.
- To test the outer length or checksum itself, add one small message of its own for it.

## 4. Order the messages

`session.connect(s_get("hello"), s_get("put"))` sends a normal `hello` before each `put` case. The cases of `hello` run before those of `put`, and a login with many text fields can use up the whole time. So give the texts of such a first message `deep=False`, which sends only their extremes. Or connect the real work after a login with fixed values, and connect a second login message with changed fields last.

Add a check of the answer with `log_fail`, and start its text with fixed words. A server that answers wrong messages with silence needs a sign of life, such as a ping after each case. If SPT runs the target in its own container, add `STATE_CHECKS` for data that must survive.

## 5. Prove that it reaches the code

Run one or two minutes first. The guide `docs/tasks/qa-rocky8.md` in the SPT repository has the commands. SPT's images are local and named `registry.internal/security-platform/spt-NAME`, and can also have another name: `docker image ls | grep spt-` shows them. If you cannot start containers, give the person the whole command and ask for `job-report.json` and the target's log.

Before you call the campaign ready, check all of these and give the numbers:

1. No `CAMPAIGN WARNING`, and no session error.
2. Every message kind had cases.
3. **How many cases got past the first checks.** Use a counter or log of the target, its coverage, or the share of answers that are not errors. If most were dropped at one check, go back to step 1 for that field.
4. The normal messages are still accepted after the run.

No findings after a run that did not reach the code says nothing about the code. Say which messages and fields the script does not have.
