"""Exercise real setup and transferred tools with two small, independent engine stores."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import profile
from image_engine import install_engine
from scripts import image_component, reader_component as reader
from test_component_setup import invoke, select
from test_image_config_id import archive


@pytest.fixture(params=["docker", "podman"])
def sender(request, tmp_path, monkeypatch):
    engine = request.param
    install_engine(engine, tmp_path, monkeypatch)
    monkeypatch.setattr(reader, "PART_BYTES", 4096)
    config = profile.load(reader.DEFAULT)
    uid, gid = (1001, 1001) if engine == "podman" else (os.getuid(), os.getgid())
    jdk = config["temurin"]["version"]
    doctor = {
        "build_sha256": "a" * 64, "profile_sha256": profile.profile_id(config),
        "wheel_count": len(profile.pins(config)), "ghidra": config["ghidra"]["version"],
        "temurin": "Temurin-" + jdk, "java_major": int(jdk.partition("+")[0].split(".")[0]),
        "mcp": config["mcp"]["version"], "python": "3.11.9", "uid": uid, "gid": gid,
    }
    tag = "spt-ghidra-reader:" + doctor["build_sha256"][:24]
    record = {"tag": "localhost/" + tag, "image_id": "sha256:" + "1" * 64,
              "profile_sha256": doctor["profile_sha256"]}
    (tmp_path / "build.json").write_text(json.dumps(record))
    (tmp_path / "source.tar").write_bytes(archive().getvalue())
    (tmp_path / tag).write_bytes(archive().getvalue())
    monkeypatch.setenv("SENDER", "yes")
    monkeypatch.setenv("TAG", tag)
    monkeypatch.setenv("LOCAL_ID", "1" * 64)
    flag = "--userns=keep-id:uid=1001,gid=1001" if engine == "podman" else f"--user={uid}:{gid}"
    monkeypatch.setenv("CALLER_FLAG", flag)
    monkeypatch.setenv("DOCTOR", json.dumps(dict(status="ok", result=doctor, error=None)))
    return SimpleNamespace(engine=engine, version=1, build_receipt=tmp_path / "build.json",
                           profile=reader.DEFAULT, delivery=tmp_path / "first")


def test_pack_rejects_unbound_input_or_changed_tag(tmp_path, sender, monkeypatch):
    original = json.loads(sender.build_receipt.read_bytes())
    for changes, code in [
        ({"profile_sha256": "0" * 64}, "PROFILE_MISMATCH"),
        ({"tag": "other:tag"}, "BAD_BUILD_RECEIPT"),
        ({"extra": "field"}, "BAD_BUILD_RECEIPT"),
        ({"image_id": "2" * 64}, "BUILD_IMAGE_MISMATCH"),
    ]:
        sender.build_receipt.write_text(json.dumps({**original, **changes}))
        with pytest.raises(image_component.Failure, match=code):
            reader.pack(sender)
    assert not (tmp_path / "doctors").exists()
    sender.build_receipt.write_text(json.dumps(original))
    doctor = json.loads(os.environ["DOCTOR"])
    with monkeypatch.context() as wrong:
        doctor["result"]["mcp"] = "0.0"
        wrong.setenv("DOCTOR", json.dumps(doctor))
        with pytest.raises(image_component.Failure, match="READER_MISMATCH"):
            reader.pack(sender)
    monkeypatch.setenv("MOVE_TAG", "yes")
    with pytest.raises(image_component.Failure, match="BUILD_IMAGE_MISMATCH"):
        reader.pack(sender)
    assert not sender.delivery.exists()


def version():
    result = json.loads((reader.ROOT / reader.DECLARATION).read_bytes())
    return dict(status="ok", result=result, error=None)


def test_earlier_recovery_delivery_uses_its_own_declaration(tmp_path, sender, monkeypatch):
    old = version()
    old["result"].pop("diagnostics")
    old["result"].update(candidate="0.1.0-dev.1", previous=None, change="initial",
                         reason="First component declaration. Existing callers keep the same defaults. "
                                "Operators can opt in to bounded capture and verified resume.")
    previous = tmp_path / "revision-2"
    declaration = previous / reader.DECLARATION
    declaration.parent.mkdir(parents=True)
    declaration.write_text(json.dumps(old["result"]))
    monkeypatch.setenv("READER_VERSION", json.dumps(old))
    reader.confirm_recovery(sender.engine, os.environ["LOCAL_ID"], previous)
    monkeypatch.setenv("READER_VERSION", json.dumps(version()))
    with pytest.raises(image_component.Failure, match="RECOVERY_MISMATCH"):
        reader.confirm_recovery(sender.engine, os.environ["LOCAL_ID"], previous)


@pytest.mark.parametrize("fault", ["missing", "store", "opt_in", "type", "extra", "diagnostics"])
def test_recovery_transfer_requires_matching_reader(tmp_path, sender, monkeypatch, fault):
    sender.with_recovery = True
    reply = version()
    preview = reply["result"]["recovery"]
    if fault == "store":
        preview["store"] = "spt.reader-checkpoint/2"
    if fault == "opt_in":
        preview["default"] = True
    if fault == "type":
        preview["default"] = 0
    if fault == "extra":
        reply["extra"] = "unrecognized"
    if fault == "diagnostics":
        reply["result"].pop("diagnostics")
    if fault != "missing":
        monkeypatch.setenv("READER_VERSION", json.dumps(reply))
    else:
        monkeypatch.delenv("READER_VERSION", raising=False)
    with pytest.raises(image_component.Failure, match="RECOVERY_MISMATCH"):
        reader.pack(sender)
    assert not sender.delivery.exists()


def test_transfer_reopen_update_and_restore(tmp_path, sender, monkeypatch):
    first = reader.pack(sender)
    initial = sender.delivery
    catalog = json.loads((initial / "catalog.json").read_bytes())
    assert list(catalog["components"]) == [reader.COMPONENT]
    item = catalog["components"][reader.COMPONENT]
    assert item["requires"] == {} and item["guide"] == reader.GUIDE
    files = item["files"]
    assert len(files["image.tar"]["parts"]) == 3
    assert {"scripts/image_component.py", "scripts/check_runtime_mounts.py", "temperature.c",
            "local_session.py", "settings.c", "reader.json", "profile.json", "docs/tasks/ghidra-server.md",
            "docs/tasks/ghidra-local.md"} <= files.keys()
    search = (reader.ROOT / "commands/saved_search.files").read_text().splitlines()
    assert all("search/" + key in files for key in search)
    assert not any(path.endswith((".lock", ".whl", "server.json", "password", ".crt")) for path in files)
    assert reader.RECOVERY not in files and reader.DECLARATION not in files
    sender.version, sender.delivery = 2, tmp_path / "second"
    sender.with_recovery = True
    monkeypatch.setenv("READER_VERSION", json.dumps(version()))
    second = reader.pack(sender)
    changed = json.loads((sender.delivery / "catalog.json").read_bytes())["components"][reader.COMPONENT]
    assert changed["guide"] == reader.RECOVERY
    assert {reader.RECOVERY, reader.GUIDE, reader.DECLARATION} <= changed["files"].keys()
    launcher, root = tmp_path / "spt", tmp_path / "installation"
    shutil.copyfile(initial / "spt", launcher)
    monkeypatch.delenv("SENDER")
    monkeypatch.setenv("LOCAL_ID", "2" * 64)
    tag = tmp_path / os.environ["TAG"]
    tag.rename(tmp_path / "sender-copy")
    loads = tmp_path / "loads"

    def change(request):
        plan = invoke(*request, launcher=launcher)
        active = invoke(*request, "--apply", plan["plan_sha256"], launcher=launcher)
        assert active == invoke("status", "--root", root, launcher=launcher)
        return Path(active["active"][reader.COMPONENT]["path"])

    def load(folder, error=None):
        proc = subprocess.run([
            sys.executable, "-B", "-E", "-s", folder / "scripts/reader_component.py", "load",
            "--engine", sender.engine, "--launcher", launcher, "--root", root,
        ], cwd=tmp_path, capture_output=True, timeout=20)
        reply = json.loads(proc.stdout)
        if error:
            assert proc.returncode == 1 and reply["result"] is None and reply["error"]["code"] == error, reply
        else:
            assert proc.returncode == 0 and reply["status"] == "ok", reply
            return reply["result"]

    request = select("init", root, [initial, "--sha256", first["sha256"]], reader.COMPONENT)
    index = sorted(files).index("image.tar")
    part = initial / "parts" / reader.COMPONENT / f"{index:06d}.000001"
    previous = part.read_bytes()
    part.write_bytes(bytes(len(previous)) if any(previous) else b"x" * len(previous))
    invoke(*request, launcher=launcher, error="DAMAGED_PART")
    assert not root.exists() and not loads.exists()
    part.write_bytes(previous)
    installed = change(request)
    initial.rename(tmp_path / "detached")
    loaded = load(installed)
    assert loaded["loaded"] and loaded["config_id"] == first["config_id"]
    assert loaded["image_id"] == "2" * 64 and first["image_id"] == "sha256:" + "1" * 64
    assert loaded["doctor"] == json.loads(os.environ["DOCTOR"])["result"]
    assert load(installed) == {**loaded, "loaded": False}
    with monkeypatch.context() as wrong:
        doctor = json.loads(os.environ["DOCTOR"])
        doctor["result"]["build_sha256"] = loaded["build_sha256"][:-1] + "b"
        wrong.setenv("DOCTOR", json.dumps(doctor))
        load(installed, "READER_MISMATCH")

    existing = tag.read_bytes()
    wrong_config = archive(user="65534").getvalue()
    tag.write_bytes(wrong_config)
    before = (tmp_path / "doctors").read_bytes()
    load(installed, "CONFIG_MISMATCH")
    assert tag.read_bytes() == wrong_config and (tmp_path / "doctors").read_bytes() == before
    tag.write_bytes(existing)
    updated = change(select("update", root, [sender.delivery, "--sha256", second["sha256"]], reader.COMPONENT))
    task = invoke("tasks", "--root", root, launcher=launcher)["active"][reader.COMPONENT]
    assert "verify version offline" in task["next_step"]
    assert load(updated)["revision"] == 2
    assert json.loads((updated / reader.DECLARATION).read_bytes()) == version()["result"]
    with monkeypatch.context() as wrong:
        wrong.delenv("READER_VERSION")
        load(updated, "RECOVERY_MISMATCH")
    monkeypatch.delenv("READER_VERSION")
    (updated / "image.tar").write_bytes(b"damaged")
    invoke("status", "--root", root, launcher=launcher, error="DAMAGED_STATE")
    restored = change(["rollback", "--root", root])
    assert restored == installed and load(restored)["revision"] == 3
    task = invoke("tasks", "--root", root, launcher=launcher)["active"][reader.COMPONENT]
    assert "Load the active image" in task["next_step"]
    assert loads.read_text().splitlines() == [os.environ["TAG"]]
