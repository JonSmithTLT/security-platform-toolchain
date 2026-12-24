"""No tracked file may offer a retired image as something to build or run."""

import json
import re
from pathlib import Path

import pytest

from test_trace_bench import repository_files


ROOT = Path(__file__).resolve().parents[1]
RETIRED = ("c-cpp-analysis", "codeql", "corpus-tools", "coverage-tools", "crash-triage", "dependency-review", "diff-impact", "eval-runner", "fuzzing",
           "ghidra-base", "ghidra-exporter", "ghidra-mcp", "gitnexus", "harness-builder", "intel-ingest", "protocol-fuzzing",
           "python-runtime", "python-wheelhouse-py312", "rag-indexer", "re-lightweight", "replay-runner", "result-normalizers", "schema-validator",
           "semgrep", "symbolic", "yara")
NAME = rf"(?:{'|'.join(RETIRED)})(?![\w-])"
USES = re.compile("|".join((
    rf"spt-{NAME}",                                       # image reference
    rf"(?<![\w-])(?:run-{NAME}(?!-)|run-replay|manage-corpus|triage-crash|hash-crash|reproduce-crash|"
    r"run-(?:afl|libfuzzer|honggfuzz)|collect-crashes|(?:build|generate|package|smoke|validate)-harness|"
    r"symbolize-stack|run-boofuzz(?!\.db)|capture-pcap|replay-boofuzz-case|emit-protocol-report|emit-triage-report|parse-(?:asan|msan|tsan|ubsan|valgrind))(?![\w-])",  # image command
    rf"images/{NAME}",                                    # these folders are gone
    r"images/(?:secrets|osv-scanner|image-scanner|sbom)(?![\w-])",  # now in images/scanners/
    r"Dockerfile\.(?:rocky8|reader)",                     # every image's recipe is Dockerfile
    rf"\bimage ['\"\\]*{NAME}",                           # $(image NAME) in the smoke driver
    rf"(?:\bmake|\$\(MAKE\))(?: [\w./$(){{}}=:-]+)* {NAME}",  # Make target, after any options
    rf"^\.PHONY:.*(?<![\w-]){NAME}",                      # Make list
    rf"^{NAME}:",                                         # Make rule
    rf"^  {NAME}:",                                       # Compose service
    rf"^\s*depends_on:.*{NAME}",                          # Compose dependency
    rf"^\s*- ['\"]?{NAME}['\"]?\s*$",                     # YAML list item
    rf"\"runtime\": \"{NAME}\"",                          # task definition
    rf"\bcompose\b.*\b(?:run|up|build)\b.* {NAME}",       # Compose command
    rf"^\s*\"{NAME}\|",                                   # tool version probe
    rf"\b(?:IMAGES|img in)\b.*(?<![\w-]){NAME}",          # image list
    r"spt-base(?![\w-])|images/base(?![\w-])|\$\(image ['\"\\]*base(?![\w-])",  # the Ubuntu base
    r"(?<![\w-])(?:start|stop)-target(?![\w-])|pipelines/protocol-fuzzing\.yaml",
    r"(?:\bmake|\$\(MAKE\))(?: (?:-\S+|\w+=\S*))* base(?![\w-])",
    r"\bcompose\b.*\b(?:run|up|build)\b(?: -\S+)* base(?![\w-])",
    r"\b(?:IMAGES\s*[:+?]?=|(?:img|image) in\b).*(?<![\w-])base(?![\w-])",
)))
# "base" is a common word, so a bare one counts only in these two files.
BASE = {
    "Makefile": re.compile(r"^\.PHONY:.*(?<![\w-])base(?![\w-])|^base:|^[\w-]+:(?: [\w-]+)* base(?![\w-])"),
    "docker-compose.yml": re.compile(r"^  base:|^\s*depends_on:.*(?<![\w-])base(?![\w-])|^\s*- ['\"]?base['\"]?\s*$"),
}
# These files tell readers of an old version what replaced an image.
HISTORY = re.compile(r"MIGRATING-1\.0\.md|RELEASE_NOTES_.*\.md")
# Redirects and the guides of the new jobs may name an old command in a paragraph that calls it retired.
REDIRECTS = {
    "KNOWN_LIMITATIONS.md",
    *(f"docs/tasks/{name}.md" for name in (
        "file-conversion", "file-diff", "file-documents", "file-evaluation",
        "file-inventory", "validate-job-report")),
}


# A link to a file of a released version shows what the image was. It builds nothing.
OLD_SOURCE = re.compile(r"https://github\.com/JonSmithTLT/security-platform-toolchain/blob/v\d[\w.-]*/[^\s)]*")


def uses(path, text):
    if HISTORY.fullmatch(path) or path == "tests/test_retired_images.py":
        return []
    text = OLD_SOURCE.sub("", text)
    # Join continued lines, so a list or a command split with backslashes is one line.
    blocks = re.split(r"\n\s*\n", text) if path in REDIRECTS else [text]
    found = []
    for block in blocks:
        if path in REDIRECTS and re.search(r"\b(?:retired|removed)\b", block, re.I):
            continue
        found += [line.strip() for line in re.sub(r"\\\r?\n\s*", " ", block).splitlines()
                  if USES.search(line) or (path in BASE and BASE[path].search(line))]
    return found


def test_no_tracked_file_builds_or_runs_a_retired_image():
    files = [path for path in repository_files() if path.is_file()]
    assert len(files) > 100
    found = {}
    for file in files:
        path = file.relative_to(ROOT).as_posix()
        try:
            text = file.read_bytes().decode()
        except UnicodeDecodeError:
            continue
        lines = uses(path, f"{path}\n\n{text}")
        if lines:
            found[path] = lines
    assert not found, json.dumps(found, indent=2)


@pytest.mark.parametrize("path,text", [
    ("Makefile", "IMAGES := base \\\n\ttools-base \\\n\tschema-validator \\\n\tsbom\n"),
    ("Makefile", "re-lightweight: base ## Build it\n"),
    ("docker-compose.yml", "services:\n  dependency-review:\n    image: x\n"),
    ("README.md", "WORKSPACE=. docker-compose run --rm dependency-review\n"),
    ("README.md", "docker run --rm registry.internal/spt-schema-validator:latest\n"),
    ("README.md", "make re-lightweight TAG=1\n"),
    ("examples/pipelines/x.yaml", '    image: spt-re-lightweight\n'),
    ("examples/x.sh", 'docker run "$(image schema-validator)"\n'),
    ("offline-bundles/README.md", "for img in base schema-validator sbom; do\n"),
    ("scripts/tool-version-inventory.sh", '    "schema-validator|jsonschema|none|python3"\n'),
    ("ci.yml", "- images/dependency-review/Dockerfile\n"),
    ("ci.yml", "- images/dependency-review/**\n"),
    ("dependabot.yml", "    directory: /images/re-lightweight\n"),
    ("examples/x.yaml", '    command: ["run-replay"]\n'),
    ("examples/x.sh", "docker run spt manage-corpus\n"),
    ("examples/x.sh", "parse-asan crash.log\n"),
    ("ci.yml", "- images/crash-triage/**\n"),
    ("ci.yml", "- images/ghidra-mcp/Dockerfile\n"),
    ("ci.yml", "- images/ghidra-base/**\n"),
    ("ci.yml", "- images/fuzzing/Dockerfile\n"),
    ("ci.yml", "- images/c-cpp-analysis/Dockerfile\n"),
    ("ci.yml", "- images/coverage-tools/**\n"),
    ("examples/x.sh", "docker run spt run-harness-builder\n"),
    ("examples/x.sh", "FUZZ_ENGINE=afl run-fuzzing\n"),
    ("examples/x.sh", "docker run spt run-libfuzzer\n"),
    ("README.md", "docker run --rm registry.internal/spt-fuzzing:latest\n"),
    ("Makefile", "IMAGES := tools-base fuzzing scanners\n"),
    ("Makefile", "IMAGES := base image-scanner yara\n"),
    ("Makefile", "IMAGES := tools-base protocol-fuzzing\n"),
    ("examples/x.sh", "docker run spt-protocol-fuzzing capture-pcap\n"),
    ("examples/x.sh", "docker run spt replay-boofuzz-case case.bin\n"),
    ("ci.yml", "- images/protocol-fuzzing/Dockerfile\n"),
    ("Dockerfile", "ARG BASE_IMAGE=registry.internal/spt-base:latest\n"),
    ("x.sh", "docker build -f images/base/Dockerfile .\n"),
    ("Makefile", "IMAGES := base tools-base\n"),
    ("Makefile", "scanners: base ## Build it\n"),
    ("Makefile", ".PHONY: base search\n"),
    ("Makefile", "\t$(MAKE) base\n"),
    ("README.md", "make TAG=1 base\n"),
    ("README.md", "docker compose build base\n"),
    ("README.md", "docker compose run --rm base\n"),
    ("docker-compose.yml", "    depends_on: [base]\n"),
    ("docker-compose.yml", "    depends_on:\n      - base\n"),
    ("examples/x.sh", 'docker run "$(image base)"\n'),
    ("examples/x.sh", "for image in base search; do\n"),
    ("ci.yml", "- images/base/**\n"),
    ("ci.yml", "- images/base/Dockerfile.rocky8\n"),
    ("x.sh", "install images/secrets/run-secrets.sh x\n"),
    ("x.sh", "docker build -f images/frontend-browser/Dockerfile.rocky8 .\n"),
    ("x.sh", "docker build -f images/fuzzing/Dockerfile.rocky8 .\n"),
    ("examples/x.sh", "docker run spt start-target\n"),
    ("ci.yml", "- images/protocol-fuzzing/toy-target.py\n"),
    ("Makefile", "PLAYBOOKS := examples/pipelines/protocol-fuzzing.yaml\n"),
    ("docker-compose.yml", "services:\n  base:\n    image: x\n"),
    ("Makefile", "symbolic: tools-base ## Build it\n"),
    ("README.md", "docker run --rm registry.internal/spt-semgrep:latest\n"),
    ("ci.yml", "- images/codeql/**\n"),
    ("Makefile", "ghidra-mcp: base ## Build it\n"),
    ("README.md", "make TAG=1 re-lightweight\n"),
    ("README.md", "make -C . build-all schema-validator\n"),
    ("Makefile", "\t$(MAKE) schema-validator\n"),
    ("Makefile", ".PHONY: base \\\n    schema-validator\n"),
    ("docker-compose.yml", "    depends_on: [schema-validator]\n"),
    ("docker-compose.yml", "    depends_on:\n      - schema-validator\n"),
    ("examples/x.sh", "docker run \"$(image 'schema-validator')\"\n"),
    ("catalog/capabilities/x.json", '  "runtime": "schema-validator",\n'),
    ("docs/tasks/file-diff.md", "The old image is retired.\n\nRun `run-diff-impact` now.\n"),
])
def test_the_check_sees_each_kind_of_use(path, text):
    assert uses(path, text)


@pytest.mark.parametrize("text", [
    "results/schema-validator/raw/validation-summary.json",
    '"validate": "schema-validator"',
    "python3 commands/file_jobs/workers/schema-validator.py --target x",
    "--expect-tool schema-validator",
    "file_job re-lightweight inventory --input x",
    "- images/ghidra-reader/Dockerfile",
    "docker run localhost/spt-ghidra-reader:1 doctor",
    "- images/qa-native/Dockerfile",
    "- images/native-rocky8/Dockerfile",
    "- images/native-rocky8/templates/**",
    "docker run spt-qa-protocol run",
    "docker build -t spt-base-rocky8 -f images/ghidra-reader/Dockerfile.base .",
    "docker run spt-tools-base:latest",
    "make tools-base",
    "  base: 4",
    "Warning: the base is old",
    "make sure that the base image is current",
    "It gives the image base, the processor and the counts",
    "IMAGES are built on a base layer",
    "- images/qa-protocol/Dockerfile",
    "results/protocol-fuzzing/normalized/protocol-campaign.json",
    "results/fuzzing/normalized/crashes.json",
    "--input examples/normalizer-fixtures/semgrep/raw/semgrep.json",
    "https://github.com/bethington/ghidra-mcp",
    "https://github.com/JonSmithTLT/security-platform-toolchain/blob/v0.1.2/images/ghidra-base/Dockerfile#L12-L31",
    "results/crash-triage/normalized/crash-triage.json",
    'tool="replay-runner", expect_exit=1',
    'assert_contract dependency-review "${OUT_DIR}/dependency-review"',
])
def test_the_check_allows_result_folders_tool_names_and_current_paths(text):
    assert not uses("README.md", text + "\n")
