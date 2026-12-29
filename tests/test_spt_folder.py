"""SPT's one folder: where it is, and how it leads to what an earlier version made."""

from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp-servers"))
import setup  # noqa: E402
import spt_folder  # noqa: E402

GUIDE = "echo $(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)"


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setattr(spt_folder, "NOTE", folder / ".config/spt/folder")
    monkeypatch.setattr(spt_folder, "SAVED", folder / ".config/spt/setup.json")
    return folder


def guide(home):
    """The folder that a command of the guides uses."""
    return subprocess.run(["bash", "-c", GUIDE], env={"HOME": str(home), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True).stdout.strip()


def test_the_commands_of_the_guides_and_the_setup_use_the_same_folder(home, tmp_path):
    assert guide(home) == str(spt_folder.current()) == f"{home}/spt-data"
    spt_folder.record(spt_folder.inside(tmp_path / "disk"))
    assert guide(home) == str(spt_folder.current()) == f"{tmp_path}/disk/spt-data"
    # The folder itself can be named too.
    assert spt_folder.inside(tmp_path / "disk/spt-data") == tmp_path / "disk/spt-data"


def test_every_guide_that_writes_finds_the_folder_in_the_same_way():
    for page in (ROOT / "docs/images").glob("*.md"):
        text = page.read_text(encoding="utf-8")
        assert text.count(".config/spt/folder 2>") == text.count(GUIDE[5:]), page
        for old in ("~/spt-try", "~/spt-exports", "~/spt-documents", "~/scan-results", "~/fuzz", "~/grype-db", "~/spt-pack"):
            assert old not in text, page


def test_the_folder_goes_next_to_what_a_setup_with_a_work_folder_made(home, tmp_path):
    spt_folder.SAVED.parent.mkdir(parents=True)
    spt_folder.SAVED.write_text(f'{{"work": "{tmp_path}/disk"}}')
    assert spt_folder.current() == tmp_path / "disk/spt-data"
    spt_folder.SAVED.write_text("broken")
    assert spt_folder.current() == home / "spt-data"


def test_folders_of_an_earlier_version_stay_and_get_links(home):
    for name in spt_folder.EARLIER.values():
        (home / name).mkdir(parents=True)
        (home / name / "mine").write_text(name)
    folder = spt_folder.current()
    for _ in range(2):
        spt_folder.adopt(folder)
        for name, before in spt_folder.EARLIER.items():
            assert (folder / name).is_symlink() and (folder / name / "mine").read_text() == before
            assert not (home / before).is_symlink()


def servers(home, **changes):
    """What setup.py does with its default settings folder, after it wrote the settings."""
    setup.lead_there(type("Args", (), {"exports": None, "documents": None, **changes}))


def test_exports_land_where_the_servers_read(home, tmp_path, capsys):
    servers(home)
    folder = home / "spt-data"
    assert guide(home) == str(folder) and (folder / "exports").is_dir() and not (folder / "exports").is_symlink()
    # A folder that a person chose. The empty one of the setup makes room for it, and it can change again.
    for name in ("one", "two"):
        chosen = tmp_path / name
        chosen.mkdir()
        servers(home, exports=str(chosen))
        assert (folder / "exports").resolve() == chosen
    assert capsys.readouterr().out == ""


def test_an_upgrade_from_1_0_reads_and_writes_the_same_exports(home):
    old = home / "spt-exports"
    (old / "program").mkdir(parents=True)
    servers(home, exports=str(old))   # The way spt-version calls it.
    (Path(guide(home)) / "exports/new").mkdir()
    assert sorted(path.name for path in old.iterdir()) == ["new", "program"]


def test_exports_in_two_places_are_named_and_not_hidden(home, tmp_path, capsys):
    (home / "spt-data/exports/mine").mkdir(parents=True)
    chosen = tmp_path / "chosen"
    chosen.mkdir()
    servers(home, exports=str(chosen))
    assert (home / "spt-data/exports/mine").is_dir()
    assert f"The servers read {chosen}, but {home}/spt-data/exports has files too" in capsys.readouterr().out


def test_a_folder_that_a_newer_version_changed_is_left_alone(home, tmp_path, capsys):
    folder = spt_folder.current()
    folder.mkdir()
    assert spt_folder.newer(folder) is None  # of 1.0, or empty
    spt_folder.record(folder)
    assert spt_folder.newer(folder) is None
    (folder / spt_folder.MARK).write_text('{"layout": 2}')
    spt_folder.record(folder)
    assert "newer SPT" in spt_folder.newer(folder)
    assert setup.main(["--projects", str(tmp_path), "--home", str(tmp_path / "servers")]) == 1
    assert "newer SPT" in "".join(capsys.readouterr()) and not (tmp_path / "servers").exists()
