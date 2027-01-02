# scripts

Tools that people and CI start from a checkout. `make help` starts the common
ones for you. Checks that run in the real images are in
[tests/containers](../tests/containers/README.md).

| Script | What it does |
|---|---|
| **Set SPT up** | |
| `first_run.py` | The guided setup behind `spt init`. It asks what you want to do, then loads or builds only that |
| `start_page.py` | What `spt` says without a terminal, its help, and what a mistyped command was meant to be. [Guide](../docs/tasks/menu.md#without-a-terminal) |
| `menu.py`, `project_menu.py`, `check_up.py` | The menu that `spt` opens in a terminal, the jobs of a project in it, and its checks and repairs. [Guide](../docs/tasks/menu.md) |
| `spt-init.sh` | Finds the downloaded files of a release, checks and unpacks them, and starts the setup of the pack. `spt init` runs it too, and it is on the release page |
| `run.py`, `run_jobs.py`, `run_record.py`, `run_repairs.py`, `run_compiler.py`, `run_ticket.py` | Start a job with one command and keep a record of it: `spt run`. The first is the command, the second has the jobs, the third the records, the fourth removes what would stop a job, the fifth takes the place of a compiler that the project names, and the sixth writes a bug for somebody else. [Guide](../docs/tasks/runs.md) |
| `replace_ghidra.py` | Puts your own Ghidra into the reader image, without internet: `spt replace-ghidra PACKAGE`. [Guide](../docs/tasks/ghidra-replace.md) |
| `browser_tests.py` | Runs the browser tests of a web project in Chromium and Firefox: `spt browser-tests`. [Guide](../docs/tasks/frontend-images.md) |
| `find_fix.py` | Finds the version and the commit that fixed a crash: `spt find-fix`. [Guide](../docs/tasks/find-fix.md) |
| `allow_agents.py` | Lets Claude Code and Codex start `spt run` without a question, tells them that SPT is here, and takes both back: `spt allow-agents`. [Guide](../docs/tasks/agents-allowed.md) |
| `run_guard.py` | What `spt run` refuses to an agent once that is allowed, and what it moves out of the project after a job |
| `live_api.py` | Which APIs the live page of `spt run web --live` reaches, and how. [Guide](../docs/tasks/frontend-develop.md#with-your-own-api) |
| `image_names.py` | Shows the images here, or gives them the name of your own registry too: `spt images`. [Guide](../docs/tasks/image-names.md) |
| `project_image.py` | Adds your repositories, packages and prebuilt libraries to an SPT image: `spt project-image`. [Guide](../docs/tasks/project-image.md) |
| `project_settings.py` | Writes or checks the `spt.toml` of your project: `spt settings FOLDER`. [Guide](../docs/tasks/settings.md) |
| **Move SPT to another machine** | |
| `testing_pack.py` | Packs the images, tools and rebuild inputs into one folder: `make testing-pack`. [Guide](../docs/tasks/testing-pack.md) |
| `testing-pack-receive.sh` | Checks, loads and tries that pack on the other machine. It travels in the pack |
| `spt_version.py` | Moves a machine to the version of a pack and back. It travels in the pack as `spt-version`, and a move puts it into `~/.local/bin` |
| `release_files.py` | Turns a pack into the files and the text of a release page. [How a release is made](../docs/ci.md#make-a-release) |
| `image_config_id.py` | Reads the ID of an image from its saved file, so that both sides can compare it |
| **File jobs without an image** | |
| `spt` | Without anything after it, it opens the menu in a terminal, and says to a script what is ready. `spt init` starts the guided setup, `spt run` starts a job or shows the runs so far, `spt settings` writes a settings file, `spt replace-ghidra` changes the Ghidra of the image, `spt browser-tests` tests a web project in both browsers, `spt find-fix` finds what fixed a crash, `spt reachability` asks whether your program can reach one, `spt images` gives the images a second name, `spt project-image` makes an image with your own packages and libraries, and `spt servers` shows the [always-running servers](../docs/tasks/server-status.md). The other commands install and start file job components. [Guide](../docs/tasks/component-setup.md) |
| `file_jobs.py` | Runs one file job: convert, compare, validate or list files. [Guide](../docs/tasks/file-jobs.md) |
| `file_job_pack.py` | Makes the file job components that `spt` installs |
| `wheel_profile.py` | Makes and checks the folder of Python packages that the reporting jobs need |
| `check_smoke_job.py` | Checks the output of a job against its manifest. The `validate` job uses it too |
| **Pinned packages and versions** | |
| `lock_wheels.py` | Updates or checks the pinned Python packages: `make python-wheel-locks` |
| `fetch_wheelhouse.py` | Downloads exactly those packages, for `spt-search` |
| `version_currency.py` | Reports pins that are behind. It runs [every week](../docs/dependencies.md) |
| **Check a machine, an image or this repository** | |
| `check_runtime_mounts.py` | Shows whether a container can read and write your folders. [Guide](../docs/tasks/linux-container-access.md) |
| `container-structure-test.py` | Compares the user, labels and other settings of the built images: `make container-structure-test` |
| `check_docs.py` | Checks the pages against the [documentation standard](../docs/contributing/documentation.md) |
| `package_guides.py` | Checks that the [frontend](../docs/tasks/frontend-choose-packages.md) and [Python](../docs/tasks/python-packages.md) package guides have every package, and writes their versions |
| `check_agent_text.py` | Finds [hidden characters](../docs/architecture/repository.md#hidden-text) in the files |
| **Look at your code** | |
| `source_census.py` | Counts how C code writes to its struct fields. [Guide](../docs/tasks/source-census.md) |
| `reachability.py` | Asks whether your real program has the same crash as the original report: `spt reachability`. [Guide](../docs/tasks/reachability.md) |
