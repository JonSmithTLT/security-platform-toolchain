"""The shared sample history must keep the commit IDs that the source-search guide states."""

import re
from pathlib import Path

from scripts import source_sample


ROOT = Path(__file__).resolve().parents[1]


def test_sample_commits_match_the_component_guide(tmp_path):
    guide = (ROOT / "docs/tasks/source-component.md").read_text(encoding="utf-8")
    stated = re.findall(r'^ +if commits != \["([0-9a-f]{40})", "([0-9a-f]{40})"\]:$', guide, re.M)
    assert len(stated) == 1
    assert source_sample.history(tmp_path) == list(stated[0])
    repo = tmp_path / "original"
    assert source_sample.git(repo, "log", "--format=%s", "main") == "offset_reading\nscale_reading"
    assert source_sample.git(repo, "ls-tree", "-r", "--name-only", "main") == "\n".join(
        [".gitignore", source_sample.DECOY, source_sample.SOURCE])
    assert (tmp_path / "meter.bundle").is_file()
