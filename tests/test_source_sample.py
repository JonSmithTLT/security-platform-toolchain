"""The sample history of the source search guide and tests is the same on every machine."""

from containers import source_sample


def test_the_sample_history_is_the_same_every_time(tmp_path):
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    commits = source_sample.history(tmp_path / "one")
    assert len(commits) == 2 and commits == source_sample.history(tmp_path / "two")
    repo = tmp_path / "one/original"
    assert source_sample.git(repo, "log", "--format=%s", "main") == "offset_reading\nscale_reading"
    assert source_sample.git(repo, "ls-tree", "-r", "--name-only", "main") == "\n".join(
        [".gitignore", source_sample.DECOY, source_sample.SOURCE])
    assert (tmp_path / "one/meter.bundle").is_file()
