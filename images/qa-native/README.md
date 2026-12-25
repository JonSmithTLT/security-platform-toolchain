# qa-native

This folder holds the recipe of the image `qa-native` and
[`malloc-limit.c`](malloc-limit.c), which makes a huge memory allocation show
up as a finding. To use the image, start with
[its page](../../docs/images/qa-native.md). Its
[guide](../../docs/tasks/qa-rocky8.md) says how to build it and fuzz with AFL++
or libFuzzer.

The recipe also copies `commands/file_jobs/workers/result-normalizers.py`, which
writes the SARIF file. Rebuild the image after a change to it.
