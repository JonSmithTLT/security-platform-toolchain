"""Real loopback mTLS and scripted protocol errors. No site identity or model is needed."""

import http.server
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
from threading import Thread

import pytest

from commands import embedding_client as gateway
from commands.saved_jobs import SavedJobs
from test_saved_search import SOURCE
from test_saved_vectors import generation


def identity(folder, name):
    cert, key = folder / (name + ".crt"), folder / (name + ".key")
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-nodes", "-days", "1", "-subj", f"/CN={name}",
        "-addext", "subjectAltName=IP:127.0.0.1", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True, timeout=15)
    return cert, key


def config(tmp, endpoint):
    return dict(endpoint=endpoint, ca_file=str(tmp / "service.crt"), client_certificate=str(tmp / "user.crt"),
                client_key=str(tmp / "user.key"), timeout=3, batch_size=2,
                profile=dict(model="tiny", revision="3", scope="fixture", normalization="none",
                             preprocessing="none", context="single function", dimensions=2, max_input_bytes=100))


def load(tmp, setup):
    (tmp / "config.json").write_text(json.dumps(setup))
    return gateway.load_client(tmp / "config.json")


def reply(data):
    rows = [{"index": i, "embedding": [len(text), 1]} for i, text in enumerate(data["input"])]
    return json.dumps(dict(data=rows[::-1], model="tiny")).encode()


@pytest.fixture(scope="module")
def service(tmp_path_factory):
    folder = tmp_path_factory.mktemp("identities")
    cert, key = identity(folder, "service")
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=identity(folder, "user")[0])
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_verify_locations(cafile=identity(folder, "rotated")[0])
    identity(folder, "stranger")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.seen.append((self.path, data, self.connection.getpeercert()["subject"]))
            body = self.server.respond(data)
            self.send_response(self.server.code)
            self.send_header("Content-Type", self.server.mime)
            self.send_header("Content-Length", str(len(body)))
            if self.server.code == 302:
                self.send_header("Location", "/redirect-target")
            self.end_headers()
            self.wfile.write(body)

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server, folder
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.fixture
def site(service, tmp_path):
    server, folder = service
    server.respond, server.seen, server.code, server.mime = reply, [], 200, "application/json"
    for asset in folder.iterdir():
        shutil.copyfile(asset, tmp_path / asset.name)
    return server, config(tmp_path, f"https://127.0.0.1:{server.server_port}/v1/embeddings")


def test_rows_rebound_to_global_positions_and_saved_profile(site, tmp_path):
    server, setup = site
    client = load(tmp_path, setup)
    jobs = SavedJobs(tmp_path / "jobs", client.profile)
    encode = client.documents_for(jobs)
    texts = ["abc", "b", "cc", "dddd", "five!"]
    assert encode(texts) == [{"index": i, "embedding": [len(text), 1]} for i, text in enumerate(texts)]
    assert [entry[:2] for entry in server.seen] == [
        ("/v1/embeddings", {"model": "tiny", "input": texts[i:i+2], "encoding_format": "float"})
        for i in (0, 2, 4)
    ]
    assert client.query("rain") == {"profile_sha256": jobs.profile_sha256, "embedding": [4, 1]}
    changed = client.profile
    changed["revision"] = "4"
    with pytest.raises(gateway.EmbeddingError, match="PROFILE_MISMATCH"):
        client.documents_for(SavedJobs(tmp_path / "jobs", changed))
    with pytest.raises(gateway.EmbeddingError, match="DESTINATION_MISMATCH"):
        gateway.EmbeddingClient(**{**setup, "profile": changed, "endpoint": "https://other.invalid/v1/embeddings"})
    assert len(server.seen) == 4


def test_ipv6_port_is_explicit():
    assert gateway._address("https://[::1]/v1/embeddings") == ("::1", 443)
    assert gateway._address("https://[::1]:8443/v1/embeddings") == ("::1", 8443)


def test_cached_callback_cannot_send_another_jobs_inputs(site, tmp_path):
    server, setup = site
    setup["profile"]["max_input_bytes"] = 1024
    client = load(tmp_path, setup)
    callback = client.documents_for(SavedJobs(tmp_path / "one", client.profile))
    directory = tmp_path / "two"
    directory.mkdir(mode=0o700)
    jobs = SavedJobs(directory, dict(client.profile, scope="other-scope"))
    source = generation(tmp_path, 3)
    first = jobs.submit("candidate", *source, dict(SOURCE, revision=4), expected_revision=0)
    assert first["result"]["state"] == "prepared"
    report = jobs.resume("candidate", *source, callback, expected_attempt=0, expected_state="prepared")
    assert report["result"]["state"] == "incomplete" and not server.seen
    correct = load(tmp_path, {**setup, "profile": dict(setup["profile"], scope="other-scope")})
    retry = jobs.resume("candidate", *source, correct.documents_for(jobs),
                        expected_attempt=1, expected_state="incomplete")
    assert retry["result"]["state"] == "ready" and server.seen


def test_reloads_identity_and_verifies_both_peers(site, tmp_path):
    server, setup = site
    client = load(tmp_path, setup)
    client.probe()
    for name in ("rotated", "stranger"):
        for suffix in (".crt", ".key"):
            shutil.copyfile(tmp_path / (name + suffix), tmp_path / ("user" + suffix))
        if name == "rotated":
            client.probe()
        else:
            with pytest.raises(gateway.EmbeddingError):
                client.probe()
    assert len(server.seen) == 2 and server.seen[0][2] != server.seen[1][2]
    setup.update(client_key=str(tmp_path / "rotated.key"), client_certificate=str(tmp_path / "rotated.crt"))
    with pytest.raises(gateway.EmbeddingError, match="TLS_FAILED"):
        load(tmp_path, {**setup, "ca_file": setup["client_certificate"]}).probe()
    with pytest.raises(gateway.EmbeddingError, match="TLS_FAILED"):
        load(tmp_path, {**setup, "endpoint": setup["endpoint"].replace("127.0.0.1", "localhost")}).probe()
    assert len(server.seen) == 2


def test_cli_and_redaction(site, tmp_path, monkeypatch, capsys):
    server, setup = site
    path = tmp_path / "config.json"
    monkeypatch.setattr(sys, "argv", ["embedding_client", "--config", str(path)])
    load(tmp_path, setup)
    assert gateway.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "ok" and result["result"]["inputs"] == 2
    assert server.seen[0][1]["input"] == gateway.SAMPLES
    server.respond = lambda _: b"untrusted diagnostics"
    for status, code in [(302, "GATEWAY_REJECTED"), (500, "GATEWAY_REJECTED"), (200, "INVALID_RESPONSE")]:
        server.code = status
        assert gateway.main() == 1
        captured = capsys.readouterr()
        assert captured.err == ""
        assert json.loads(captured.out) == {"status": "error", "result": None, "error": {"code": code}}
    assert len(server.seen) == 4
    path.write_text('{"profile":{},"profile":{}}')
    assert gateway.main() == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "INVALID_CONFIG"


def test_input_validation_precedes_first_request(site, tmp_path):
    server, setup = site
    client = load(tmp_path, setup)
    encode = client.documents_for(SavedJobs(tmp_path / "jobs", client.profile))
    for invalid in ([], ["a"] * 33, ["one", "two", "é" * 51], [" "], ["\udfff"], [None], "text"):
        with pytest.raises(gateway.EmbeddingError, match="INVALID_INPUT"):
            encode(invalid)
    for bad in (dict(batch_size=True), dict(timeout=0), dict(client_key="relative.key"), dict(batch_size=33)):
        with pytest.raises(gateway.EmbeddingError, match="INVALID_CONFIG"):
            load(tmp_path, {**setup, **bad})
    for site_url in ("http://host", "https://host:0", "https://host:65536", "https://host:abc",
                     "https://user@host", "https://host?key=", "https://host#", "https://a..b",
                     "https://host\n", "https://test/other", "https://host\\bad"):
        with pytest.raises(gateway.EmbeddingError, match="INVALID_ENDPOINT"):
            gateway.destination(site_url + gateway.ROUTE)
    with pytest.raises(gateway.EmbeddingError, match="CHECK_TLS_FILES"):
        load(tmp_path, {**setup, "client_key": str(Path(tmp_path, "missing.key"))}).probe()
    assert server.seen == []


def test_invalid_provider_results(site, tmp_path, monkeypatch):
    server, setup = site
    client = load(tmp_path, setup)
    one, two = dict(index=0, embedding=[1, 2]), dict(index=1, embedding=[2, 1])
    for bad in ([], [one], [one, one], [one, two, two], [one, {**two, "index": True}],
                [one, {**two, "index": -1}], [one, {**two, "index": 2}],
                *([one, dict(index=1, embedding=v)] for v in (
                    [False, 1], [0, 0], [1, 2, 3], [1e60, 2], [float("inf"), 2], "payload", 1, [1]
                ))):
        server.respond = lambda _, rows=bad: json.dumps(dict(data=rows, model="tiny")).encode()
        with pytest.raises(gateway.EmbeddingError, match="INVALID_RESPONSE"):
            client.probe()
    for raw, reason in ((b'{"model":"tiny","model":"tiny"}', "INVALID_RESPONSE"),
                        (b'{"model":"other"}', "MODEL_MISMATCH"), (b"\xff", "INVALID_RESPONSE")):
        server.respond = lambda _, body=raw: body
        with pytest.raises(gateway.EmbeddingError, match=reason):
            client.probe()
    server.respond = reply
    server.mime = "text/plain"
    with pytest.raises(gateway.EmbeddingError, match="INVALID_RESPONSE"):
        client.probe()
    server.mime = "application/json"
    monkeypatch.setattr(gateway, "MAX_RESPONSE", 7)
    with pytest.raises(gateway.EmbeddingError, match="INVALID_LENGTH"):
        client.probe()


def test_no_auto_retry_on_timeout(site, tmp_path, monkeypatch):
    server, setup = site
    sent = []

    def unavailable(*args, **kwargs):
        sent.append(1)
        raise TimeoutError("untrusted timeout details")

    monkeypatch.setattr(gateway.http.client.HTTPSConnection, "request", unavailable)
    with pytest.raises(gateway.EmbeddingError, match="^GATEWAY_TIMEOUT$"):
        load(tmp_path, setup).probe()
    assert sent == [1] and not server.seen
