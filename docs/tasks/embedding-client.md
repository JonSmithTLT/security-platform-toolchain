# Connect saved-program jobs to an embeddings service

Choose this optional Python client when the approved service accepts
[float embeddings](https://developers.openai.com/api/reference/resources/embeddings/methods/create/)
at `POST /v1/embeddings` with mutual TLS. The application still decides
who may send which text and where. The job store, keyword index, publication
decision and search results stay local. An existing vector search needs one
embedded query. The client never sends a database, path, credential field
or source identifier in the request body. **The text itself can contain
sensitive symbols, addresses, signatures or comments.** Authorize both the
listing and questions first. Use local keyword search if they must stay here.

## Check a destination

Use the approved saved-job Python environment, CPython 3.11 on Linux.
Use [saved-jobs version 4](saved-job-components.md) or the matching
[client sources](saved-program-jobs.md#exercise-a-scheduled-delivery-offline).
For an end-to-end job, see the [operator guide](program-job.md).
Start at the directory containing `commands/`. Put the following JSON outside
the transfer and outside Git, in a private directory. Replace every example
value, including the model identifier and dimensions. Specify only paths to
PEM files. The key must be usable without a password prompt.

```json
{
  "endpoint": "https://gateway.example.invalid/v1/embeddings",
  "ca_file": "/example/trust/issuer.pem",
  "client_certificate": "/example/identity/client.pem",
  "client_key": "/example/identity/client.key",
  "batch_size": 8,
  "timeout": 15,
  "profile": {
    "scope": "example-private-program",
    "model": "example-model",
    "revision": "example-fixed-revision",
    "preprocessing": "UTF-8 as rendered",
    "context": "single saved function",
    "normalization": "service default",
    "dimensions": 384,
    "max_input_bytes": 4096
  }
}
```

```bash
read -rp 'Absolute path to the trusted JSON file > ' config
python3.11 -B -E -s -m commands.embedding_client --config "$config"
```

Expect `status=ok`, two inputs, the configured width and a profile digest.
This sends two short synthetic sentences, one about rain and one about music.
A successful probe confirms the response contract for those inputs. It cannot
prove semantic quality, the backing weights, absence of silent truncation or
whether the gateway requires the client certificate for *other* callers.
Verify service policy separately. A narrow batch limit can be set to one.

## Connect an application

The [job API](saved-program-jobs.md) takes a callback for missing document
vectors. Bind it to the same profile used when preparing the job. Use one
worker at a time for a given state directory. In this example `state`,
`snapshot`, `store`, `receipt`, `job` and the observed job `report` come
from your approved submission. The query is a separate model input.

```python
from commands.embedding_client import load_client
from commands.saved_jobs import SavedJobs

client = load_client(config)
jobs = SavedJobs(state, client.profile)
# Submit first, or reopen a prior job with this profile. Check permissions here.
attempt = jobs.resume(job, snapshot, store, receipt, client.documents_for(jobs),
                      expected_state=report["state"], expected_attempt=report["attempt"])
if attempt["status"] != "ok" or attempt["result"]["state"] != "ready":
    raise RuntimeError("Hold publication and check job status")
verification = jobs.verify(job, client.query(control_text), expected_record_id=control_id)
```

Use an independent control. Inspect the result and its native evidence before
calling `activate`. Treat a miss as a failed control. Once published, pass
`client.query(question)` to `jobs.search`. Ranking always returns the nearest
available items up to the requested limit. An unrelated query can still have
a first hit. Check provenance and test unrelated controls before relying on
the ranking. No similarity threshold is assumed.

## Failure and recovery

* Only `model`, an `input` array and `encoding_format: float` go in the JSON
  body. Every reply must be HTTP 200 and UTF-8 JSON, with an exact `model`
  match and one numeric `embedding` at each zero-based input `index`.
  Out-of-order rows work. Invalid indices, non-finite values, zero vectors,
  the wrong width and responses over 16 MiB fail the entire callback.
* The saved profile binds the configured endpoint by digest. Its other
  labels record your assertions about the fixed deployment. The client
  applies no custom instructions or normalization. Use a service that
  accepts the same format for document and query inputs. Preserve a stable
  model revision, scope, rendering and byte limit. If they change, use a
  new profile and separate state. A server alias can change behind the
  same model string. Check its revision with the operator.
* Requests go directly to the configured HTTPS host using the supplied CA
  and client identity. The client reloads the files for each request. See
  [Python TLS verification](https://docs.python.org/3.11/library/ssl.html#ssl.PROTOCOL_TLS_CLIENT).
  There are no redirects, proxy discovery or automatic retries. Allow
  1–32 texts per request and 1–1,048,576 bytes per input. A lower limit
  from a tokenizer or server still applies. No client-side truncation.
* `timeout` is a per-socket-operation timeout in seconds (positive, at most
  120). The application should set an overall worker deadline. If a
  sub-batch fails, even previously sent text in that callback may be sent
  again on resume. Check the current attempt and state first. Counts of
  `document_inputs` only reflect completed callbacks. Check service counters
  for actual requests. A failed attempt leaves the prior publication intact.
* The standalone probe and `EmbeddingError.code` report stable error codes.
  Check `CHECK_TLS_FILES` and `TLS_FAILED` against the identity, hostname
  and issuing CA. For `GATEWAY_REJECTED`, `MODEL_MISMATCH` or
  `INVALID_RESPONSE`, confirm the endpoint contract with the operator.
  A worker may instead report `incomplete` and `CHECK_ENCODER_OR_POINTS`.
  Use the synthetic probe to narrow down the cause. Keep logs free of
  model inputs, raw replies and local configuration.
