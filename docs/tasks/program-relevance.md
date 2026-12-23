# Check retrieval quality before publishing a saved program

Use this check to decide whether a particular model and listing are useful
for your questions. It measures one ready job, including an unpublished
candidate. It neither activates a job nor records or clears its independent
publication check. A successful measurement can report **zero** good hits.

## Bring an independent answer key

Follow [program import](program-import.md) with the
[approved embeddings client](embedding-client.md). Prepare and resume
using `client.profile` and `client.documents_for(api.jobs)`. Use the same
model profile for this check. Keep the bare `receipt` from `prepare` as
a private JSON file alongside the approved controls. The
[operator command](program-job.md) writes that file for you. Use
[saved-jobs version 5](saved-job-components.md) or the matching source
transfer. Run in the client directory with its CPython 3.12 environment.

Choose real tasks **before** looking at scores. For a known question,
get the expected function address independently from the saved program
at the exact revision. Use `function-` followed by its lowercase hexadecimal
address with no leading zeros, preserving one zero for address zero.
For example, `00401020` becomes `function-401020`. Include an unrelated
question with a null target to expose plausible-looking irrelevant results.
Keep the question set and expected answers under version control in your
own private workspace, alongside the approved model revision.

Replace this example with 2–32 cases including both kinds. Each ID must
be unique and contain only ASCII letters, numbers, dots, dashes and
underscores, at most 64 characters. Each non-null target must exist in the
pinned listing. Authorize every question for transmission to the gateway.
The command checks the whole list, the profile, the receipt and the saved
source digest before starting requests.

```json
[
  {
    "id": "conversion",
    "question": "Which routine converts a temperature reading for the display?",
    "expected_record_id": "function-401020"
  },
  {
    "id": "unrelated",
    "question": "How is a seat on the night train reserved?",
    "expected_record_id": null
  }
]
```

## Run and inspect

With `config` set to your trusted local gateway settings, supply the original
job ID, private state and index directories, approved snapshot directory,
receipt file and question file. The limit can be 2–20. Choose a new output
file so a failed retry cannot replace an earlier measurement.

If the job uses [shared vectors](saved-vector-recovery.md#choose-how-to-store-vectors),
include `--shared-vectors` alongside `--state` in the command below.
Use the same client version and storage option as the worker.

```bash
set -euo pipefail
umask 077
report=$(mktemp)
echo "$report"
python3.12 -B -E -s -m commands.program_relevance \
  --config "$config" --job "$job" --state "$state" --store "$store" \
  --snapshot "$snapshot" --receipt "$receipt_file" --cases "$cases_file" \
  --limit 5 > "$report"
jq -e 'select(.status == "ok") | .result |
  {job_id,source,known,unique_first,found_in_page,unrelated,query_inputs,
   cases:[.cases[] | {id,position,tied_first,top_gap,best:.records[0]}]}' "$report"
```

An application can call `commands.program_relevance.evaluate(api, job,
snapshot, receipt, cases, client, limit=5)` with the same `ProgramImport`
instance and a decoded list. An error returns a stable code and no partial
report. Inspect the saved JSON even on a nonzero exit. Budget one query
per case and zero document embeddings. The client validates each query
vector before requesting the next. All approved questions can reach the
gateway before the local scan discovers a damaged point.

The check scans the named job once. It verifies every link and point,
even those outside every result page. It still computes one cosine score
per function per question. Each question keeps only its best `limit`
matches, with earlier listing rows first on equal scores. The client
reopens each winning page and checks the cited bytes before returning
the report. A different publication becoming active cannot redirect the
check to another job.

* Compare `unique_first` and `found_in_page` to `known`. A tie can count
  as found but cannot count as a unique first hit. `position` is one-based
  within this result page. It is null for a miss or a null target.
* Inspect every unrelated case. The nearest function can be irrelevant
  even with a large `top_gap`, the difference between first and second
  cosine scores. Only one available result means a null gap. Scores are
  not probabilities. No automatic relevance cutoff is applied.
* Each returned match includes a record ID, vector and input hashes, a
  point ID, a chunk ID and a checked evidence span. Reopen the cited bytes
  under the named manifest and source revision. Keep the report private.
  Question text and raw function contents are omitted from its output.
  `cases_sha256` binds the ordered JSON list, including the question text.
  Treat this digest as sensitive too. A known question set is easy to hash.

To compare changes, hold the source, questions and limit constant when
changing the model. Use separate state per profile. Review misses, ties
and unrelated hits before a person or application makes a publication
decision. A small fixture cannot establish production recall, latency or
a useful cutoff for a different corpus.
