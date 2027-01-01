"""The questions about the login of a Ghidra Server, and what becomes of the answers. Docker is not needed."""

import hashlib
import importlib.util
import json
import os
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ghidra_login_test", ROOT / "mcp-servers/ghidra_login.py")
login = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(login)
PASSWORD = "not a real password"


@pytest.fixture
def answers(monkeypatch):
    """Type these answers. A question too many ends the test."""
    waiting = []
    monkeypatch.setattr("builtins.input", lambda question="": waiting.pop(0))
    monkeypatch.setattr(login.getpass, "getpass", lambda question: PASSWORD)
    return waiting


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "server.json").write_text(json.dumps(dict(id="lab", host="ghidra.example.invalid", port=13100, username="viewer")))
    (tmp_path / "password").write_text(PASSWORD)
    return tmp_path


def test_the_password_goes_only_through_standard_input(monkeypatch):
    calls = []

    def run(command, **options):
        calls.append((command, options.get("input")))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(login.subprocess, "run", run)
    monkeypatch.setattr(login, "stored", lambda volume: True)
    login.keep("image", "volume", {"server.json": "{}", "password": PASSWORD, "ca.crt": None})
    assert not any(PASSWORD in part for command, _ in calls for part in command)
    assert [json.loads(text)["password"] for _, text in calls if text] == [PASSWORD]


@pytest.mark.parametrize("answer, result", [("", login.OTHER_GHIDRA), ("y", login.OTHER_GHIDRA), ("n", False)])
def test_a_server_of_another_version_keeps_the_login_for_another_ghidra(monkeypatch, tmp_path, answers, capsys, answer, result):
    """What was typed is right. So one Enter keeps it, and nobody is asked for it again."""
    kept = []

    def sign_in(*_):
        raise login.Refused("SERVER_VERSION_UNSUPPORTED")
    for name, value in {"before": lambda *_: None, "certificate": lambda *_: "certificate", "clean": lambda *_: None, "sign_in": sign_in,
                        "keep": lambda image, volume, data, *_: kept.append((volume, data["password"])), "restart": lambda volume: pytest.fail("it cannot sign in")}.items():
        monkeypatch.setattr(login, name, value)
    monkeypatch.setattr(login.Path, "home", lambda: tmp_path)
    answers += ["ghidra.example.com", "", "", "viewer", "", answer, *["n"] * (result is False)]
    assert login.ask_until_it_works("image", "volume", 1) is result and not answers
    assert (("volume", PASSWORD) in kept) is bool(result)
    said = capsys.readouterr().out
    assert said.count("cannot connect to a server of this version") == 1 and ("keeps the login" in said) is bool(result)


def test_q_leaves_the_questions_about_a_login(answers):
    answers += ["ghidra.example.com", "Q"]
    with pytest.raises(KeyboardInterrupt):
        login.ask()
    assert not answers


@pytest.mark.parametrize("word, reads, expected", [
    ("name=seccomp", (), 1234), ("name=rootless", (0,), 0), ("name=rootless", (1234,), 1234), ("name=rootless", (), None)])
def test_the_user_in_a_container_is_tried_where_docker_says_rootless(monkeypatch, tmp_path, word, reads, expected):
    """It can say so and keep the user numbers. Then root there is not you, and could not read the token."""
    tried = []

    def docker(*arguments, **_):
        if arguments[0] == "run":
            mount, user = next(part for part in arguments if str(part).endswith(":/mine:ro")), next(part for part in arguments if str(part).startswith("--user="))
            tried.append(int(user.partition("=")[2].partition(":")[0]))
            assert "--cap-drop=ALL" in arguments and (Path(mount.removesuffix(":/mine:ro")) / "mine").stat().st_mode & 0o777 == 0o600
            return subprocess.CompletedProcess(arguments, int(tried[-1] not in reads), "", "cat: Permission denied")
        return subprocess.CompletedProcess(arguments, 0, word, "")

    monkeypatch.setattr(login, "docker", docker)
    monkeypatch.setattr(login.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(login.os, "getuid", lambda: 1234)
    login.tried_owner.cache_clear()
    if expected is None:
        with pytest.raises(login.Failure, match="(?s)neither root nor your own number, 1234.*Permission denied"):
            login.owner("image")
    else:
        assert login.owner("image") == expected
    assert tried == ([] if word == "name=seccomp" else [0] if reads == (0,) else [0, 1234]) and not list(tmp_path.iterdir())


@pytest.mark.parametrize("code, keep, kept", [(None, False, True), ("LOGIN_REFUSED", True, False),
                                              ("CERTIFICATE_NOT_TRUSTED", True, False), ("CONNECTION_FAILED", False, False),
                                              ("CONNECTION_FAILED", True, True), ("SERVER_VERSION_UNSUPPORTED", True, True)])
def test_only_a_login_that_works_replaces_the_stored_one(monkeypatch, tmp_path, code, keep, kept):
    places, removed = [], []

    def sign_in(*_):
        if code:
            raise login.Refused(code)
        return ["Weather"]

    monkeypatch.setattr(login, "keep", lambda image, volume, data, *_: places.append(volume))
    monkeypatch.setattr(login, "sign_in", sign_in)
    monkeypatch.setattr(login, "clean", removed.append)
    monkeypatch.setattr(login.Path, "home", lambda: tmp_path)
    try:
        found = login.check_and_keep("image", "volume", {}, 1, "bridge", lambda exc: keep)
        assert found == (None if code else ["Weather"])
    except login.Failure:
        assert not kept
    assert ("volume" in places) == kept
    # Before the trial and after it.
    assert removed == ["volume", "volume"] and places[0].startswith("volume-new-")


@pytest.mark.parametrize("addresses, stored", [(["192.0.2.7"], "192.0.2.7"), (["127.0.1.1"], None), ([], None)])
def test_a_name_that_only_this_machine_knows_gets_its_address(monkeypatch, tmp_path, addresses, stored):
    """The certificate is still checked for the name, so the address only says where to go."""
    places, tries = [], []

    def lookup(host, *_):
        if not addresses:
            raise socket.gaierror
        return [(socket.AF_INET, 1, 6, "", (address, 0)) for address in addresses]

    def sign_in(*_):
        tries.append(json.loads(places[-1][1]["server.json"]).get("address"))
        if tries[-1] is None:
            raise login.Refused("SERVER_NOT_FOUND")
        return ["Weather"]

    monkeypatch.setattr(login.socket, "getaddrinfo", lookup)
    monkeypatch.setattr(login, "keep", lambda image, volume, data, *_: places.append((volume, data)))
    monkeypatch.setattr(login, "sign_in", sign_in)
    monkeypatch.setattr(login, "clean", lambda volume: None)
    monkeypatch.setattr(login.Path, "home", lambda: tmp_path)
    data = {"server.json": json.dumps({"id": "lab", "host": "lab-ghidra", "port": 13100, "username": "viewer"}), "password": PASSWORD}
    if stored:
        assert login.check_and_keep("image", "volume", data, 1, "bridge", lambda exc: False) == ["Weather"]
        assert places[-1][0] == "volume" and json.loads(places[-1][1]["server.json"])["address"] == stored
        assert json.loads(places[-1][1]["server.json"])["host"] == "lab-ghidra" and tries == [None, stored]
    else:
        with pytest.raises(login.Refused, match="SERVER_NOT_FOUND"):
            login.check_and_keep("image", "volume", data, 1, "bridge", lambda exc: False)
        assert tries == [None]


def test_a_login_from_the_questions(answers, tmp_path, monkeypatch):
    ca = tmp_path / "ca.pem"
    ca.write_text("certificate")
    answers += ["ghidra.example.invalid", "", "lab", "viewer", str(ca)]
    first = login.ask()
    assert json.loads(first["server.json"]) == {"id": "lab", "host": "ghidra.example.invalid", "port": 13100,
                                                "username": "viewer"}
    assert first["password"] == PASSWORD and first["ca.crt"] == "certificate" and not answers
    # Only a new password: Enter keeps the rest.
    answers += ["", "", "", "", ""]
    assert login.ask(first) == first
    # Another server never gets the old certificate without a question.
    answers += ["other.example.invalid", "", "", "", "public"]
    other = login.ask(first)
    assert other["ca.crt"] is None and json.loads(other["server.json"])["id"] == "other.example.invalid"
    answers += [""]
    assert login.ask() is None
    answers += ["localhost"]
    with pytest.raises(login.Failure, match="container itself"):
        login.ask()
    answers += ["build_server.example.invalid"]
    with pytest.raises(login.Failure, match="underscore"):
        login.ask()


@pytest.mark.parametrize("answer, sent", [("yes", True), ("y", False), ("", False)])
def test_no_password_is_asked_before_a_person_trusts_the_certificate(answers, tmp_path, monkeypatch, capsys, answer, sent):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp_path / "key", "-out",
                    tmp_path / "crt", "-days", "2", "-subj", "/CN=lab"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "crt", tmp_path / "key")
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        with context.wrap_socket(listener.accept()[0], server_side=True) as stream:
            stream.recv(1)

    threading.Thread(target=serve, daemon=True).start()
    port = listener.getsockname()[1] - 1
    real = socket.create_connection
    monkeypatch.setattr(ssl, "create_connection", lambda address, *rest, **more: real(("127.0.0.1", address[1]), *rest, **more))
    asked = []
    monkeypatch.setattr(login.getpass, "getpass", lambda question: asked.append(1) or PASSWORD)
    answers += ["lab.example.invalid", str(port), "", "viewer", "server", answer]
    if sent:
        assert ssl.PEM_cert_to_DER_cert(login.ask()["ca.crt"]) == ssl.PEM_cert_to_DER_cert((tmp_path / "crt").read_text())
    else:
        with pytest.raises(login.Failure, match="does not send the password"):
            login.ask()
    assert bool(asked) == sent
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert((tmp_path / "crt").read_text())).hexdigest().upper()
    assert digest in "".join(capsys.readouterr().out.split()).replace(":", "")
    listener.close()


@pytest.mark.parametrize("found, answer, deleted", [(["Weather"], "", True), (["Weather"], "n", False), (None, None, False)])
def test_the_plain_password_goes_away_only_after_a_check_and_a_yes(folder, answers, monkeypatch, capsys, found, answer, deleted):
    monkeypatch.setattr(login, "check_and_keep", lambda *_: found)
    monkeypatch.setattr(login, "docker", lambda *command, **_: subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(login.sys.stdin, "isatty", lambda: True, raising=False)
    folder.chmod(0o755)
    (folder / "password").chmod(0o644)
    answers += [] if answer is None else [answer]
    checked = login.take_over(folder, "image", "volume", 1)
    # A server of an older setup still needs the file.
    with monkeypatch.context() as context:
        context.setattr(login, "served_from", lambda place: place == folder)
        login.offer_to_delete(folder, checked)
        assert (folder / "password").exists() and "still reads" in capsys.readouterr().out
    # So does a person who changed it after the check. Nothing is asked then.
    if checked:
        os.utime(folder / "password", (1, 1))
        login.offer_to_delete(folder, checked)
        assert (folder / "password").exists()
        os.utime(folder / "password", ns=(checked, checked))
        capsys.readouterr()
    login.offer_to_delete(folder, checked)
    assert (folder / "password").exists() != deleted and (folder / "server.json").exists() and not answers
    assert "change the password on the server too" in capsys.readouterr().out


def test_a_folder_with_links_or_without_a_password_is_refused(folder):
    (folder / "password").rename(folder / "real")
    with pytest.raises(login.Failure, match="has no password"):
        login.from_folder(folder)
    (folder / "password").symlink_to("real")
    with pytest.raises(login.Failure, match="must be a file"):
        login.from_folder(folder)


@pytest.mark.parametrize("before", [False, True])
def test_an_old_folder_never_replaces_a_stored_login_without_a_check(folder, monkeypatch, capsys, before):
    def check(image, volume, data, user, network, unchecked):
        if not unchecked(login.Refused("CONNECTION_FAILED")):
            raise login.Refused("CONNECTION_FAILED")

    monkeypatch.setattr(login, "check_and_keep", check)
    monkeypatch.setattr(login, "stored", lambda volume: before)
    monkeypatch.setattr(login, "docker", lambda *command, **_: subprocess.CompletedProcess(command, 0, "", ""))
    assert login.take_over(folder, "image", "volume", 1) is (None if before else False)
    assert ("keeps the login that it has" in capsys.readouterr().out) == before


@pytest.mark.parametrize("code, certificate", [("LOGIN_REFUSED", ""), ("CERTIFICATE_NOT_TRUSTED", "public")])
def test_after_a_mistake_only_the_wrong_answer_is_typed_again(answers, monkeypatch, tmp_path, code, certificate):
    ca = tmp_path / "ca.pem"
    ca.write_text("certificate")
    tried = []

    def check(image, volume, data, *_):
        tried.append(data)
        if len(tried) == 1:
            raise login.Refused(code)
        return []

    monkeypatch.setattr(login, "check_and_keep", check)
    monkeypatch.setattr(login, "before", lambda *_: None)
    monkeypatch.setattr(login, "docker", lambda *command, **_: subprocess.CompletedProcess(command, 0, "", ""))
    answers += ["ghidra.example.invalid", "13200", "lab", "viewer", str(ca), "", "", "", "", "", certificate]
    assert login.ask_until_it_works("image", "volume", 1)
    assert not answers and tried[0]["server.json"] == tried[1]["server.json"]
    assert tried[1]["ca.crt"] == (None if certificate else "certificate")
    # The certificate that failed is not offered again.
    if certificate:
        monkeypatch.setattr(login, "certificate", lambda *_: "fresh")
        answers += ["", "", "", "", ""]
        assert login.ask({"server.json": tried[0]["server.json"]})["ca.crt"] == "fresh"
