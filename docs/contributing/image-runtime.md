# Runtime conventions for SPT images

Apply these conventions to new commands and document exceptions when updating
an existing image. A base layer, a batch task and a long-running service have
different success conditions. State which one the image provides.

## Startup and configuration

- Use a non-root final user. The [SPT base](../../images/tools-base/Dockerfile) creates
  `spt` with UID and GID 1001. Document the actual identity and any writable
  paths. Test the site's UID mapping with a read-only input and a new output
  directory. A bind mount keeps its host permissions.
- Give the image a documented default command. Preserve argument boundaries,
  standard streams and the child exit status. Use `exec` for the final process.
  The [shared entrypoint](../../common/entrypoint.sh) runs under `tini` in the base.
- List each setting, default, units and permitted values. For new settings use
  explicit command options first, then environment overrides, then documented
  defaults. Reject invalid values before writing results. Mount credentials
  read-only and pass a file path. Keep credentials out of examples, logs,
  argument values, image layers and result metadata.
- Describe whether the task runs with `--network none`. For a LAN service,
  name each required endpoint by function, its authentication method and the
  behavior on timeout. Keep dependency downloads in the connected build step.

## State and results

| Purpose | Convention |
|---|---|
| Input | Mount read-only. Check the intended file exists before counting a run as successful. |
| Job output | A writable `ARTIFACTS_DIR` (default `/artifacts`), and a non-sensitive `JOB_ID` if a program needs to know the run by name. Ask a person for neither a new name nor a new folder: `commands/job_folder.py` makes the name and moves older results aside. See the [artifact layout](../../common/artifact-layout.md). |
| Scratch | Use a per-run temporary directory. A restart may discard it. |
| Persistent state | Declare a dedicated writable mount, its owner, format version, recovery procedure and upgrade path. Keep a working copy until its replacement has been verified. |
| Logs | Send diagnostics to stderr via [the log helpers](../../common/logging.sh). Choose `LOG_LEVEL` from `debug`, `info`, `warn` and `error`. Keep protocol stdout free of banners and progress. |

For batch work, document the exit code, the job report in the
[form of every SPT answer](../tasks/answers.md) and task-specific evidence the caller needs. Distinguish a failed check from
an incomplete run. A successful process with no eligible input may have
checked nothing. For services, document readiness, a useful request and
response, and how to recover from a disconnect. A listening port alone
does not establish that a requested operation works.

## Say what it does

**Whoever starts a command always knows what it is doing.** This holds for every
command of every image that can take longer than about ten seconds:

- It says at once what it starts, and for how long if that is known.
- While it works, it names the step and how far that is, such as `Step 2 of 3:
  build` and `12 of 32`. "Still at work" alone is not enough when the tool knows more.
- It ends with a summary in words: the result, the counts that matter and where
  the files are.
- All of this goes to stderr. A program that reads stdout gets the same as before.
- A job that can take hours also keeps its last state in `heartbeat.json` in the
  output folder, in the form of every SPT answer, with a `state` and a `timestamp`. See
  [the fields of the fuzzing jobs](../tasks/qa-rocky8.md#progress-for-a-program).

For colors, boxes and signs in a terminal, use
[`terminal_ui.py`](../../common/terminal_ui.py). It gives plain text where these
don't work, or with `NO_COLOR`. The fuzzing images also have
[a dashboard](../tasks/qa-rocky8.md#the-dashboard), which only a terminal gets.

For a tool that is silent while it works, a shell wrapper uses `log_watch_start`
from the [log helpers](../../common/logging.sh). It takes a function that prints
the step, for example from the tool's own log.

### The screen for a person

In a terminal, a command can show more than lines: the steps as they go, the outcome in
a band, and what to do next. Everything else gets the plain lines, unchanged.

- The look is in [`terminal_ui.py`](../../common/terminal_ui.py), and the steps, the
  band and the lists are in [`result_screen.py`](../../common/result_screen.py). Red is only for a
  finding or a failure, yellow for what needs a look, green for a good end.
- The first thing after the steps is the outcome. Then come the few things to act on,
  worst first, and the folder with the rest. Show no more than fits on one screen.
- Say only what the result files say. If the screen can't draw a result, it shows the
  command's own words.
- A command with a screen does not wait for its terminal. While it works, it writes through `SCREEN` in
  `result_screen.py`, and it writes its files before the result on the screen.
- Text from a scanned file goes through `terminal_ui.cut`, which takes control codes out.

The scans show how a shell wrapper does it: `spt_screen "$@"` before `spt_stoppable`, then
`log_step` and `log_step_note` for each step. The
[screen](../../images/scanners/scan_screen.py) runs the wrapper again without a terminal,
and draws those steps and the result files. A command in Python draws them itself, with the
class `Live`, as [`native_screen.py`](../../commands/native_screen.py), the Ghidra reader's
[`screen.py`](../../commands/ghidra_reader/screen.py) and [`qa_result.py`](../../commands/qa_result.py) do.

## Verify the boundary

Run `python -m pytest -q tests/test_entrypoint.py` in the
[CI environment](../ci.md). The test runs the real entrypoint with a small
child process, both with the shared logger and, when available, the fallback.
It checks argument forwarding, directory creation, diagnostic separation and
exit status. Images that replace the entrypoint need their own checks.

Before claiming an image works after transfer, run the documented command
on a clean recipient with the advertised mounts, identity and network access.
Use the [Linux access probe](../tasks/linux-container-access.md) on each
target filesystem when the image has a POSIX shell, `cat` and `id`. Otherwise
exercise the same host edit, container replacement and host delete sequence
through the application. Create only managed directories. Preserve the
ownership and permissions of pre-existing source trees.
Verify a known result, an invalid input and a restart if state is retained.
Record the exact image digest and expected outputs with the release.

## Add an image

For an offline batch task on the shared base:

1. Add a new image directory under `images/<name>/`.
2. Include a `Dockerfile` that accepts `ARG BASE_IMAGE` and inherits
   `FROM ${BASE_IMAGE}`. Use [`tools-base`](../../images/tools-base/README.md), and install
   Rocky packages with [`spt-packages`](../../images/tools-base/README.md#install-packages-in-a-recipe).
3. Add a `run-<name>.sh` wrapper that sources `/usr/local/lib/spt/logging.sh`
   and calls `emit-job-report` at the end.
4. Ensure the wrapper can run with Docker `--network none`.
5. Update `Makefile`, add a `README.md` for the image, and list it in
   [`images/README.md`](../../images/README.md).
6. Write [its page](documentation.md#every-image-page-has-the-same-parts) in `docs/images/`,
   and add the name to [the check](../../scripts/check_docs.py).
