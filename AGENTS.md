# Working on this repository

For people and agents who change SPT. To use SPT, start at the
[front page](README.md).

- SPT is nine Docker images and the programs in them.
  [How the repository is arranged](docs/architecture/repository.md) says what
  each folder holds.
- `make help` lists what you can build, check and pack. `make test` runs the
  tests that need no image. [CI checks](docs/ci.md#reproduce-locally) says what
  to install first.
- A change to an image or its programs also needs the check in the real image.
  The `qualify-*` scripts in `.github/ci/` and the files in
  [tests/containers](tests/containers/README.md) do that. A test compares the
  answer with a known right one, not only that something answered.
- A page follows the [documentation standard](docs/contributing/documentation.md).
  Run each command on it before you write it down, then
  `python3 scripts/check_docs.py`.
- The images are Rocky Linux 8 and work without internet. Base images,
  downloaded files, and Python and npm packages are pinned to a version and a
  checksum. Rocky packages are not. [How to update one](docs/dependencies.md).
- A folder in `images/` is an image. What no image, guide or test uses does not
  stay. A command that goes away gets a line in [MIGRATING-1.0.md](MIGRATING-1.0.md).
- Fill in the pull request template, and say what you ran and what you did not.
  Merge with a merge commit.
