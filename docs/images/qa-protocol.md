# qa-protocol

**Bottom line:** sends thousands of wrong messages to a network program and tells
you which ones break it. It keeps the exact bytes, so you can send them again.
The fuzzer is [boofuzz](https://github.com/jtpereyra/boofuzz), an open source
project. [What SPT adds](../tasks/qa-rocky8.md#what-is-boofuzz-and-what-is-spt).

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-qa-protocol:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. Python 3.11 or 3.12 to test a program in its own container |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 0.4 GB, or 140 MB to transfer |

## Use it for

- Fuzzing a server that speaks TCP, UDP or TLS, with a script that describes its messages
- Finding crashes, hangs, wrong answers, damaged data and messages that make it take a lot of memory
- Sending a finding again, to see whether it is real or a fix worked

To fuzz a function or a program that reads a file, take
[qa-native](qa-native.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load qa-protocol
```

Or build it, in minutes, with internet:

```bash
make qa-protocol
```

`docker image ls | grep qa-protocol` shows it when it is there.

## First run

This fuzzes a small server with a planted bug, both from the image. It takes about 10 seconds.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/qa-protocol
# Keep an earlier result under another name.
if [ -e $try/result ]; then mv $try/result $try/result.$(date +%s); fi
mkdir -p $try/result
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e JOB_ID=first-run -v "$try/result:/artifacts" \
    registry.internal/security-platform/spt-qa-protocol:latest \
    run --campaign /opt/spt/examples/qa/protocol/campaign_template.py \
    --target-script /opt/spt/examples/qa/protocol/stateful_target.py \
    --max-cases 0 --timeout 60 > $try/job.json
cat $try/result/results/protocol-fuzzing/reports/protocol-summary.md
```

A good run finds the bug: a value with `%` in it gives an internal error.

```text
Stop reason: completed
...
Findings: 1
...
Protocol check failed: internal error reply
```

## Use it on your own work

**1. Describe your messages.** Copy
[the template](../../examples/qa/protocol/campaign_template.py) and replace its
messages with yours. **Set `STATE_CHECKS = []`**, or your job stops at once: the
ones in it ask questions that only the sample server knows. Change `check_reply`
too: it names the answers that count as errors. Get one good message answered
first, because a program drops a message whose fixed parts are wrong, and then
nothing behind that check is tested. For a text with its length in front, use
`ctx.text(...)`.

**2. Run it against your program in its own container.** Start in the repository
folder. After `--` comes the `docker run` line that starts your program:

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
results=$spt/results/$(basename "$PWD")-protocol
mkdir -p "$results"
JOB_ID=my-first-job python3.12 commands/qa_protocol_target.py run \
    --fuzzer-image registry.internal/security-platform/spt-qa-protocol:latest \
    --artifacts-dir "$results/job-1" --state-dir "$results/state" \
    --workspace $spt/scripts --campaign MY_CAMPAIGN.py \
    --port 9000 \
    -- docker run MY_IMAGE
```

First put your script in `$spt/scripts`. `--port` is where
your program listens. It runs until you press Ctrl+C or no case is
left. `--timeout 12h` sets an end, also in
[a settings file](../tasks/settings.md). For UDP or TLS, add
`--transport udp` or `--transport tls`. After a crash, your program gets
a new container. To go on, use a new `JOB_ID` and
`--artifacts-dir`, the same `--state-dir` and `--resume`.

**3. Send the findings again.** This says which are `reproduced`. A job with
findings ends with this command, filled in:

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
results=$spt/results/$(basename "$PWD")-protocol
JOB_ID=my-replay python3.12 commands/qa_protocol_target.py replay \
    --fuzzer-image registry.internal/security-platform/spt-qa-protocol:latest \
    --from-job "$results/job-1" --from-state-dir "$results/state" \
    --artifacts-dir "$results/replay-1" -- docker run MY_IMAGE
```

## Read the result

While it runs in a terminal, a [dashboard](../tasks/qa-rocky8.md#the-dashboard)
shows the problems, the speed and the current field.
`heartbeat.json` in the output folder has [the same for a program](../tasks/qa-rocky8.md#progress-for-a-program).

**The exit code doesn't tell you whether it found something.** 0 means that the
job ran to its end, with or without findings. 1 means that it did not: read
the last line on the screen. 2 means a wrong option.

| In `results/protocol-fuzzing/` | What it has |
|---|---|
| `reports/protocol-summary.md` | Start here: the counts and the findings |
| `tool-result.json` | Every finding with its first case |
| `normalized/protocol-fuzzing.sarif` | The same for tools that read SARIF |
| `raw/` | The bytes that were sent and received. They can hold passwords |

Each finding is a lead until a replay brings it back.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `mount a fresh empty output directory` or `ARTIFACTS_NOT_EMPTY` | The result folder has an older job | Use a new folder |
| `set JOB_ID` | The job has no name | Add `-e JOB_ID=NAME`, or put `JOB_ID=NAME` in front |
| `STATE_CHECK_UNUSABLE` | `STATE_CHECKS` still has the sample's questions | Set `STATE_CHECKS = []`, or [write your own](../tasks/qa-rocky8.md#state-checks) |
| `TARGET_START_FAILED` | Your program listens on another port or starts slowly | Check `--port`, or raise `--target-ready-seconds`. Its output is in `raw/target/` |
| `TARGET_HANDSHAKE_VERSION` | Repository and image have different versions | Build the image again |
| `BOOFUZZ_FAILED`, and `not allowed to raise maximum limit` in the log | Docker limits core dumps on this machine | Set `LimitCORE=infinity` in Docker's service |
| `LOCAL_TARGET_ONLY` | The program is on another machine | Test a copy here, or see [the guardrail](../tasks/qa-rocky8.md#guardrails-and-capture) |
| No findings at all | The program often drops every message | Look at its log, and correct your fixed parts |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- It knows only the messages that your script describes.
- It can't measure code coverage.
- TLS: the data inside is fuzzed, not the handshake. DTLS and client certificates
  don't work.
- A program that needs other services must bring them in its container.

## More

- [Everything about protocol fuzzing](../tasks/qa-rocky8.md#protocol-qa-qa-protocol):
  [state checks](../tasks/qa-rocky8.md#state-checks),
  [UDP and TLS](../tasks/qa-rocky8.md#udp-and-tls-targets) and
  [memory](../tasks/qa-rocky8.md#messages-that-take-a-lot-of-memory)
- [The recipe](../../images/qa-protocol/README.md)
