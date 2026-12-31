# Check a release selector offline

Use this example to verify that a trusted staged Playwright runner can launch
headless Chromium and read a completed UI update. Two fictional products
share version 1.8. A version check alone could accept the previous product.

## Prepare the runner

Run from the repository root on an isolated Linux runner with Node 22.
Supply these inputs separately from the [frontend npm cache](frontend-packages.md).

- `SPT_PLAYWRIGHT_DIR` is the absolute project directory containing
  `node_modules/playwright` and its matching `playwright-core`. Both packages
  must resolve inside the staged `node_modules` directory. A dependency
  installed in a parent directory can disappear during transfer.
- `SPT_CHROMIUM_PATH` is the absolute path to the staged Chromium executable.
  Include its runtime libraries and a writable temporary directory.
- Leave `SPT_PLAYWRIGHT_VERSION` unset for the [repository lock](../../requirements/frontend/package-lock.json).
  For a separately qualified runner, set it to the exact installed Playwright
  version. Both packages must match. The [check](../../examples/frontend-browser-smoke/run.cjs)
  compares the launched browser version with the Chromium entry in that
  runner's `playwright-core/browsers.json`.

Keep network isolation in place for the entire runner. For a preloaded
container use `--pull=never --network none`. The check loads [local HTML](../../examples/frontend-browser-smoke/release.html)
into an offline browser context, blocks service workers and rejects routed
requests. It starts no server and runs no package installer. An npm cache
or a successful import check alone leaves browser readiness unverified.

## Run both controls

Use a non-root account. Replace the paths with the locations in your
runner. With a different site UID or GID, check [Linux file access](linux-container-access.md)
before the application test. For a minimal copy, preserve the source paths
of `examples/frontend-browser-smoke/{release.html,run.cjs}` and
`requirements/frontend/package-lock.json`. These files do not contain
Node, the staged runner, shared libraries or the browser. Take those from
the separately verified delivery. Start at the root of the copy.

```bash
export SPT_PLAYWRIGHT_DIR=/opt/ui-runner
export SPT_CHROMIUM_PATH=/opt/browsers/chromium/chrome
# Use the lock by default. For a separate runner set SPT_PLAYWRIGHT_VERSION instead.
node examples/frontend-browser-smoke/run.cjs
```

Expect exit 0 and one JSON object in the [form of every SPT answer](answers.md), with `status` set to `ok` and `error` set
to `null`. Keep `data.playwright` and `data.chromium` with the run record.
The ordered `data.releases` array should contain both entries.

```json
[
  {"id": "compass-18", "text": "Compass 1.8 / build 41"},
  {"id": "gauge-18", "text": "Gauge 1.8 / build 73"}
]
```

```bash
node examples/frontend-browser-smoke/run.cjs --stale
```

Expect exit 1, `status` set to `error`, `data` set to `null` and
`error.code` equal to `STALE_RELEASE`. The second update completes while
showing Compass details for Gauge. The check waits for the matching
completion number and cleared busy flag before comparing the selection,
returned ID and visible build. Only the first verified ID and visible
build repeated for the second selection count as stale. A blank display,
unrelated result, timeout or launch failure fails a different check.

With the full source tree and [pytest available](../ci.md), run both controls and check their exact
outcomes together. Without the opt-in flag the [tests](../../tests/test_frontend_browser.py)
exercise only local preflight when Node is present.

```bash
SPT_RUN_BROWSER=1 python3 -m pytest -q tests/test_frontend_browser.py
```

## Recover from a failure

| `error.code` | Action |
|---|---|
| `MISSING_BROWSER` | Check the executable path and permissions inside the runner. |
| `MISSING_RUNNER` or `RUNNER_MISMATCH` | Check the project root, both package versions and browser metadata. |
| `LAUNCH_FAILED` or `BROWSER_MISMATCH` | Restore the matching offline browser and libraries. Check write access to the temporary directory. |
| `INTERACTION_FAILED` or `UNEXPECTED_REQUEST` | Inspect the local fixture and completion markers. Keep it self-contained. |
| `STALE_RELEASE` during the normal run | Check which release populated the details before accepting the build. |
| `INVALID_ARGUMENTS` | Remove unknown arguments. This is exit 2. Other failures exit 1. |

A pass covers this fixture, runner and browser pair. Verify the transferred
image and the target application separately before claiming support.
