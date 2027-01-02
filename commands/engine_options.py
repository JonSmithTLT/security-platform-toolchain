#!/usr/bin/env python3
"""What a person can tell AFL++ and libFuzzer in addition to what SPT tells them: a dictionary, a time limit for each
input, and any other option of the engine that does not take away what a campaign needs."""

from __future__ import annotations

import difflib
import getopt
import hashlib
import math
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import qa_tools

MAX_DICTIONARY_BYTES = 16 * 1024 * 1024

# The options of afl-fuzz 5.03c, as it gives them to getopt(), without -L: its value is optional, which Python can't read.
AFL_OPTIONS = "a:Ab:B:c:CdDe:E:f:F:g:G:hi:I:K:l:m:M:nNo:Op:P:Qr:s:S:t:T:uUV:w:WXx:YzZ"
# Those that SPT sets, and what to use instead.
AFL_TAKEN = {
    "i": "--corpus", "o": "--state-dir", "M": "--cores", "S": "--cores", "x": "--dictionary", "t": "--input-timeout",
    "E": "--max-runs", "V": "--timeout", "f": "", "C": "", "h": "", "n": "", "b": "",
}
LIBFUZZER_TAKEN = {
    "dict": "--dictionary", "timeout": "--input-timeout", "runs": "--max-runs", "max_total_time": "--timeout",
    "malloc_limit_mb": "--max-allocation-mb", "rss_limit_mb": "--max-allocation-mb",
    "jobs": "--cores", "workers": "--cores", "fork": "--cores", "artifact_prefix": "", "exact_artifact_path": "",
    "ignore_remaining_args": "--target-arg", "merge": "", "merge_control_file": "", "merge_inner": "", "help": "",
    "minimize_crash": "", "minimize_crash_internal_step": "", "cleanse_crash": "", "print_final_stats": "",
    "close_fd_mask": "", "handle_usr1": "", "stop_file": "", "seed_inputs": "--corpus", "verbosity": "",
    "timeout_exitcode": "", "error_exitcode": "", "collect_data_flow": "", "data_flow_trace": "", "run_equivalence_server": "",
    "use_equivalence_server": "", "analyze_dict": "", "features_dir": "", "reload": "", "seed": "", "mutation_graph_file": "",
}
AFL_ENV_TAKEN = {
    "AFL_NO_UI", "AFL_FORCE_UI", "AFL_TMPDIR", "AFL_AUTORESUME", "AFL_TARGET_ENV", "AFL_FUZZER_STATS_UPDATE_INTERVAL",
    "AFL_BENCH_UNTIL_CRASH", "AFL_BENCH_JUST_ONE", "AFL_PATH", "AFL_NO_CRASH_README", "AFL_PIZZA_MODE", "AFL_FINAL_SYNC",
    "AFL_SHA1_FILENAMES", "AFL_NO_SYNC", "AFL_EXIT_WHEN_DONE", "AFL_EXIT_ON_TIME",
}


@dataclass
class EngineOptions:
    dictionaries: Sequence[Path] = ()
    input_seconds: float = 0.0  # 0: the engine's own limit
    args: Sequence[str] = ()
    env: Sequence[str] = ()
    checked_env: dict[str, str] = field(default_factory=dict)
    dictionary: Path | None = None  # all of them in one file
    words: list[tuple[str, bytes]] = field(default_factory=list)  # what they held at the start
    engine: str = "afl"  # as check() gets it

    @property
    def input_ms(self) -> int:
        return math.ceil(self.input_seconds * 1000)

    @property
    def allowed_seconds(self) -> float:
        """How long the target may take for one input. What takes longer counts as a hang."""
        if self.engine == "libfuzzer":
            return math.ceil(self.input_seconds) or 1200
        own = self.checked_env.get("AFL_HANG_TMOUT", "")
        return self.input_seconds or min(1.0, int(own) / 1000 if own.isdecimal() else 1.0)

    def check(self, engine: str) -> None:
        """Refuse what the engine would not take, or what would take a part of the campaign away from SPT."""
        self.engine = engine
        bad = qa_tools.QAToolError
        if not (self.input_seconds == 0 or 0.005 <= self.input_seconds <= 86400):
            raise bad("BAD_INPUT_TIMEOUT", "--input-timeout must be from 0.005 to 86400 seconds, or 0 for the engine's own limit")
        for file in self.dictionaries:
            if file.is_symlink() or not file.is_file():
                raise bad("DICTIONARY_MISSING", f"The dictionary is not a regular file: {file}")
            if file.stat().st_size > MAX_DICTIONARY_BYTES:
                raise bad("DICTIONARY_TOO_LARGE", f"The dictionary is larger than {MAX_DICTIONARY_BYTES // 1024 ** 2} MB: {file}")
            self.words.append((file.name, file.read_bytes()))
        taken: list[tuple[str, str]] = []
        if engine == "afl":
            try:
                options, rest = getopt.getopt(list(self.args), AFL_OPTIONS)
            except getopt.GetoptError as exc:
                raise bad("BAD_ENGINE_ARG", f"SPT can't pass this to afl-fuzz: {exc}. Give an option and its value as two --engine-arg") from exc
            if "--" in self.args:
                raise bad("BAD_ENGINE_ARG", "What follows -- is for the target. For that there is --target-arg")
            if rest:
                raise bad("BAD_ENGINE_ARG", f"Not an option of afl-fuzz: {rest[0]}. For arguments of the target there is --target-arg")
            taken = [(name, AFL_TAKEN[name[1]]) for name, _ in options if name[1] in AFL_TAKEN]
        else:
            for arg in self.args:
                match = re.fullmatch(r"-([a-z][a-z0-9_]*)=.*", arg, re.DOTALL)
                if match is None:
                    raise bad("BAD_ENGINE_ARG", f"Not an option of libFuzzer, which look like -name=value: {arg}")
                if match[1] in LIBFUZZER_TAKEN:
                    taken.append((f"-{match[1]}", LIBFUZZER_TAKEN[match[1]]))
            if self.env:
                raise bad("BAD_ENGINE_ENV", "--engine-env is for the AFL_ variables of AFL++. libFuzzer has none")
        if taken:
            name, instead = taken[0]
            raise bad("BAD_ENGINE_ARG", f"SPT sets {name} itself" + (f". Use {instead}" if instead else ", because the campaign depends on it"))
        for text in self.env:
            name, equals, value = text.partition("=")
            if not equals or not re.fullmatch(r"AFL_[A-Z0-9_]+", name) or "\0" in value:
                raise bad("BAD_ENGINE_ENV", f"--engine-env needs AFL_NAME=VALUE, not {text}")
            if name in AFL_ENV_TAKEN:
                raise bad("BAD_ENGINE_ENV", f"SPT sets {name} itself, because the campaign depends on it")
            self.checked_env[name] = value

    def check_names(self, program: str, env: dict[str, str], folder: Path) -> None:
        """libFuzzer only warns of a name that it does not know, and goes on without the option."""
        names = [arg[1:].partition("=")[0] for arg in self.args]
        if not names:
            return
        try:
            done = subprocess.run([program, "-help=1"], cwd=folder, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):  # the campaign itself says what is wrong with the target
            return
        known = re.findall(r"^ ([a-z][a-z0-9_]*) *\t", (done.stdout + done.stderr).decode("utf-8", "replace"), re.MULTILINE)
        for name in names if "max_len" in known else []:
            if name not in known:
                near = difflib.get_close_matches(name, known, n=1)
                raise qa_tools.QAToolError("BAD_ENGINE_ARG", f"libFuzzer has no option -{name}" + (f". Did you mean -{near[0]}?" if near else ""))

    def prepare(self, folder: Path) -> None:
        """Put the dictionaries together, because libFuzzer reads one."""
        if self.words:
            self.dictionary = folder / "dictionary"
            self.dictionary.write_bytes(b"\n".join(words for _, words in self.words) + b"\n")

    def afl(self) -> list[str]:
        return [*(["-x", str(self.dictionary)] if self.dictionary else []), *(["-t", str(self.input_ms)] if self.input_seconds else []), *self.args]

    @property
    def writes_in_place(self) -> bool:
        """Whether something can write into a file of AFL++'s queue instead of replacing it: AFL++ with -N, or a custom mutator."""
        return bool({"AFL_CUSTOM_MUTATOR_LIBRARY", "AFL_PYTHON_MODULE"} & self.checked_env.keys()) or any(
            name == "-N" for name, _ in getopt.getopt(list(self.args), AFL_OPTIONS)[0])

    @property
    def longest(self) -> int:
        """How much of an input libFuzzer reads. Without -max_len it is never more than 1 MiB."""
        lengths = [arg.partition("=")[2] for arg in self.args if arg.startswith("-max_len=")]
        return int(lengths[-1]) if lengths and lengths[-1].isdecimal() and int(lengths[-1]) else 1 << 20

    def libfuzzer(self) -> list[str]:
        return [
            *([f"-dict={self.dictionary}"] if self.dictionary else []),
            *([f"-timeout={math.ceil(self.input_seconds)}"] if self.input_seconds else []),  # whole seconds only
            *self.args,
        ]

    def record(self) -> dict[str, Any]:
        """For fuzz-campaign.json."""
        return {
            "dictionaries": [{"name": name, "sha256": hashlib.sha256(words).hexdigest()} for name, words in self.words],
            "input_timeout_seconds": self.input_seconds or None, "allowed_seconds": self.allowed_seconds, "engine_args": list(self.args), "engine_env": list(self.env),
        }
