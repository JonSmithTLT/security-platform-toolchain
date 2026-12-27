# Project rules for findings

A project can keep a small file of rules that name a known crash, rate it for
that project, or mark it accepted and quiet. The rules change only how SPT
*reports* a finding, never whether it is kept: an accepted crash still has its
record, its first reproducing input and its replay. This is for two things a
team asks for:

- *Quiet a known crash.* A failure that is intentional, or that only the test
  rig trips, flagged so it stops crowding the new findings.
- *Give this pattern our own identity.* A recurring crash gets a project name,
  and if wanted a rating, a reason or a ticket.

The rules live in `finding-rules.toml`, beside [`spt.toml`](settings.md),
reviewed in code review and shared in git — the way teams keep Valgrind and
sanitizer suppression files. [`finding-report`](finding-report.md) reads it and
shows the result; the [store](finding-store.md) keeps an `accepted` flag so a
site can filter or collapse on it.

## What a rule matches

A rule matches at one of two scopes, on fields an input cannot forge:

- **A fingerprint** — one exact crash by its crash key (`match.crash_key`, one
  value or a list of them). Narrowest.
- **A failure type** — a `match.kind` (crash_report's normalized kind, such as
  `integer-overflow` or `data-race`), narrowed by a function **anywhere in the
  crash stack** (`match.function`, not only the top frame), a source file
  (`match.file`), a program (`match.program`), or the access `match.access =
  "read" | "write"` when the project wants to accept one and not the other (a
  write is the worse case).

All `match.*` fields in one rule hold together (AND); `match.crash_key` holds if
the crash is any one of its values (OR). To give one cause's several symptoms a
single identity, give several rules the same `name`. A rule may also match on
`match.log_text`; then the report says it leaned on log text, which an input can
influence. A rule never matches on input bytes, sizes or addresses.

To **accept** (silence) a type rule, it must name a kind and be limited to at
least one of function, file or program, so it cannot quiet crashes it was not
written for — unless the team deliberately accepts a kind program-wide, which the
report always shows as a wide rule.

## What a rule does

A rule carries up to three effects, and must say who, why and when:

- **Identity:** a `name` (required), optional `reason` and `ticket`.
- **Rating:** `rating = "none" | "normal" | "soon" | "emergency"` — the project's
  own haste for this pattern. SPT's own rating is always shown too.
- **Accepted and quiet:** `accept = true`.

`reason` and `reason_kind` are required (no silent rules), along with `who` and
`since` (a date). `until` (a date) is optional and recommended for an accept: the
accept then expires and the finding speaks up again, so a stale accept cannot
hide a regression forever. The reason has a kind:

- `intentional` — the behaviour is on purpose.
- `environment` — the test rig cannot reach this.
- `test-stand-in` — the rig feeds wrong data (the sanitizer is right; the test is
  at fault — never reported as a false alarm).

`environment` and `test-stand-in` both mean the code is **not exercised as it
would be in production**, so the report says so: a quiet there is not a clean
bill of health.

An accept covers only what it accepted. If the same place later shows something
worse or different — a write where a read was accepted, or another kind at the
same function — it is shown, with a note that it only partly matches the accepted
rule and is rated by SPT, not accepted. An accept that does not name
`match.access` covers a read, not the worse write: for a kind where a write is
worse (an out-of-bounds or invalid access), such an accept does **not** quiet a
write, a read that also writes, or a crash whose log does not say read or write —
any of those is shown with SPT's own rating, since a write cannot be ruled out.
To accept one and not the other, name `match.access`. A broken rule, or one that
uses a field SPT does not evaluate yet, is reported as a gap (`RULE_BROKEN`,
`RULE_FIELD_UNSUPPORTED`, `RULE_NOT_CHECKED`) — never skipped — and never allowed
to quiet anything on its other conditions alone. A `--rules` path that does not
exist is reported as `RULES_FILE_MISSING`, so a mistyped path cannot look like
“no rule matched”; a project with no rules simply omits `--rules`.

## Use it

```
python3 commands/finding_report.py build FINDING.json \
    --frames FRAMES.txt --rules finding-rules.toml [--program NAME] > RECORD.json
python3 commands/finding_report.py render RECORD.json
```

With `--rules`, the record gains a `project` block when a rule matched, and the
report grows a **Project rule** section with the name, the reason and its kind,
who set it and when, the project rating beside SPT's own, and whether it is
accepted. The rule gaps travel as the answer's gaps. An example file:

```toml
[[rule]]
name = "checksum-wrap"
match.crash_key = "deadbeefdeadbeef"
accept = true
rating = "normal"
reason_kind = "intentional"
reason = "the checksum is meant to wrap; not a memory bug"
ticket = "PROJ-9"
who = "aisha"
since = 2026-11-02
until = 2027-06-01
```

The store keeps the `accepted` flag, so a site lists the quiet ones on their own:

```
python3 commands/finding_store.py list STORE.db --accepted
python3 commands/finding_store.py list STORE.db --not-accepted
```

## Limits

- `match.alloc_function` (match on the allocation-site function, to catch a bad
  read where the function that allocated the memory is not in the crash stack)
  is not evaluated yet: a rule that uses it is reported `RULE_FIELD_UNSUPPORTED`
  and never silences anything. It is the next rules change.
- The fuzzing summary and dashboard do not yet collapse accepted crashes, and SPT
  does not yet generate sanitizer suppressions from accept rules to keep a run
  going past a crash. Both are planned.

## More

- [Judge whether a found bug matters](finding-report.md) — the report this feeds.
- [Keep the findings in a store](finding-store.md) — where the `accepted` flag lives.
- [The one answer form](answers.md) — how gaps travel.
