"""Transfer metadata-only wheel fixtures through the actual offline setup command."""

import shutil
from argparse import Namespace
from pathlib import Path

import pytest

from scripts import wheel_delivery as delivery
from scripts import wheel_profile
from test_component_setup import ROOT, invoke, select
from test_file_delivery import cli
from test_wheel_profile import sha, supply


DOMAINS = {
    "runtime": ("runtime-wheels", "core-python"),
    "security-research": ("research-wheels", "security-research-python"),
    "rag": ("rag-wheels", "rag-light"),
}
VOCAB = "vocabulary/9b5ad71b2ce5302211f9c61530b329a4922fc6a4"


@pytest.fixture
def sender(tmp_path, monkeypatch):
    for _, group in DOMAINS.values():
        supply(tmp_path, group)
    source = tmp_path / "input"
    checksums = tmp_path / "approved"
    checksums.write_text("".join(f"{sha(p)}  {p.parent.name}/{p.name}\n" for p in sorted(source.glob("*/*.whl"))))
    vocabulary = tmp_path / "synthetic words"
    vocabulary.write_bytes(b"fixture vocabulary\n")
    monkeypatch.setattr(delivery, "CHECKSUMS", checksums)
    monkeypatch.setattr(delivery, "VOCAB_SHA256", sha(vocabulary))
    return Namespace(source=source, delivery=tmp_path / "first kit", select=list(DOMAINS), vocabulary=vocabulary)


def pack(args):
    receipt = delivery.compose(args)
    media = args.delivery
    assert receipt["sha256"] == sha(media / "catalog.json")
    assert receipt["launcher_sha256"] == sha(media / "spt") == sha(ROOT / "scripts/spt")
    assert receipt["transfer_bytes"] == sum(p.stat().st_size for p in media.rglob("*") if p.is_file())
    assert receipt["profile_sha256"].keys() == set(args.select)
    ids = {DOMAINS[key][0] for key in args.select}
    assert receipt["component_sha256"].keys() == ids == {p.name for p in (media / "parts").iterdir()}
    return receipt


def test_select_then_add_just_rag_and_rollback_without_media(tmp_path, sender):
    all_profiles = pack(sender)
    first = sender.delivery
    root = tmp_path / "installed components"
    launcher = tmp_path / "retained spt"
    shutil.copyfile(first / "spt", launcher)

    def run(*args, error=None):
        return invoke(*args, launcher=launcher, error=error)

    initial = select("init", root, [first, "--sha256", all_profiles["sha256"]], "runtime-wheels", "research-wheels")
    plan = run(*initial)
    assert not root.exists()
    prior = run(*initial, "--apply", plan["plan_sha256"])
    assert prior["active"].keys() == {"runtime-wheels", "research-wheels"}
    first.rename(tmp_path / "first disconnected")

    second = tmp_path / "rag only"
    sender.delivery, sender.select = second, ["rag"]
    extra = pack(sender)
    assert extra["component_sha256"]["rag-wheels"] == all_profiles["component_sha256"]["rag-wheels"]
    update = select("update", root, [second, "--sha256", extra["sha256"]], "rag-wheels")
    plan = run(*update)
    assert plan["changes"] == {"rag-wheels": [None, 1]}
    # Corrupt just the vocabulary after preview. The accepted wheels cannot authorize that change.
    words, = [p for p in (second / "parts/rag-wheels").iterdir() if sha(p) == delivery.VOCAB_SHA256]
    words.write_bytes(b"x" * words.stat().st_size)
    run(*update, "--apply", plan["plan_sha256"], error="DAMAGED_PART")
    assert run("status", "--root", root) == prior
    words.write_bytes(sender.vocabulary.read_bytes())
    active = run(*update, "--apply", plan["plan_sha256"])["active"]
    second.rename(tmp_path / "second disconnected")
    assert run("status", "--root", root)["active"] == active
    assert all(active[name] == item for name, item in prior["active"].items())
    for key, (component, group) in DOMAINS.items():
        entry = active[component]
        folder = Path(entry["path"])
        assert entry["version"] == 1 and entry["requires"] == {}
        assert entry["sha256"] == all_profiles["component_sha256"][component]
        assert Path(entry["guide"]).read_text(encoding="utf-8").strip()
        lock = f"requirements/py311/{group}.lock"
        assert (folder / lock).read_bytes() == (ROOT / lock).read_bytes().replace(b"\r\n", b"\n")
        digest = all_profiles["profile_sha256"][key]
        assert wheel_profile.verify(key, folder / "profile", digest) == digest
        if key == "rag":
            assert sha(folder / VOCAB) == delivery.VOCAB_SHA256
        else:
            assert not (folder / "vocabulary").exists()
    back = run("rollback", "--root", root)
    assert run("rollback", "--root", root, "--apply", back["plan_sha256"])["active"] == prior["active"]


def reject(args):
    with pytest.raises((delivery.spt.Problem, ValueError, OSError)):
        delivery.compose(args)
    assert not args.delivery.exists() and not args.delivery.is_symlink()


def test_reject_bad_selection_and_wrong_vocabulary_before_publication(sender):
    vocabulary = sender.vocabulary
    for profiles, words in [([], None), (["reporting"], None), (["runtime", "runtime"], None),
                            (["runtime"], vocabulary), (["rag"], None)]:
        sender.select, sender.vocabulary = profiles, words
        reject(sender)
    sender.select, sender.vocabulary = ["rag"], vocabulary
    vocabulary.write_bytes(b"unapproved")
    reject(sender)


def test_bad_wheel_or_unsafe_destination_cannot_publish_or_replace(tmp_path, sender):
    sender.select, sender.vocabulary = ["runtime"], None
    receipt = pack(sender)
    with pytest.raises((delivery.spt.Problem, ValueError, OSError)):
        delivery.compose(sender)
    assert sha(sender.delivery / "catalog.json") == receipt["sha256"]
    sender.delivery = sender.source / "nested"
    reject(sender)
    sender.delivery = tmp_path / "second kit"
    sender.select.append("security-research")
    next((sender.source / "security-research-python").glob("*.whl")).write_bytes(b"changed")
    reject(sender)


def test_cli_cannot_supply_its_own_approval_list(sender):
    cli(ROOT / "scripts/wheel_delivery.py", "--source", sender.source, "--delivery", sender.delivery,
        "--select", "runtime", "--checksums", delivery.CHECKSUMS, error="USAGE")
    assert not sender.delivery.exists()
