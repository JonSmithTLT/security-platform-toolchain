"""Probe an approved mTLS embeddings gateway using only two synthetic sentences."""

import hashlib
import http.client
import json
import math
from pathlib import Path
import re
import ssl
import sys
from urllib.parse import urlsplit

from commands.vector_cli import Parser
from commands.vector_recovery import BATCH, fingerprint, ordered, unpack
from common.spt_export import InvalidExport, MIB, decode, read_small

ROUTE = "/v1/embeddings"
MAX_RESPONSE = 16 * MIB
SAMPLES = ["Rain fell overnight.", "A violin has four strings."]


class EmbeddingError(Exception):
    """Only stable codes cross this boundary. Never include request or response data."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _address(endpoint):
    # Require an explicit route and an unambiguous host. No URL credentials,
    # percent escapes, fragments, query strings or alternate request targets.
    if type(endpoint) is not str or not re.fullmatch(
        r"https://(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?/v1/embeddings", endpoint
    ):
        raise EmbeddingError("INVALID_ENDPOINT")
    try:
        parsed = urlsplit(endpoint)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise EmbeddingError("INVALID_ENDPOINT") from None
    if not host or port == 0 or len(host) > 253 or (":" not in host and any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        for label in host.split(".")
    )):
        raise EmbeddingError("INVALID_ENDPOINT")
    return host, 443 if port is None else port


def destination(endpoint):
    """Bind the saved-job profile to the exact configured URL without storing it there."""
    _address(endpoint)
    return "mtls-" + hashlib.sha256(endpoint.encode("ascii")).hexdigest()


def _response(reply):
    if reply.status != 200:
        raise EmbeddingError("GATEWAY_REJECTED")
    mime = reply.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
    size = reply.getheader("Content-Length")
    transfer = reply.getheader("Transfer-Encoding")
    if (mime != "application/json" or reply.getheader("Content-Encoding") not in (None, "identity")
            or (transfer is not None and (transfer.lower() != "chunked" or size is not None))):
        raise EmbeddingError("INVALID_RESPONSE")
    if size is not None and (not re.fullmatch(r"[0-9]{1,10}", size) or int(size) > MAX_RESPONSE):
        raise EmbeddingError("INVALID_LENGTH")
    raw = reply.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE or (size is not None and len(raw) != int(size)):
        raise EmbeddingError("INVALID_LENGTH")
    return decode(raw)


class EmbeddingClient:
    """One immutable encoder selection. The application authorizes the inputs."""

    def __init__(self, profile, *, endpoint, ca_file, client_certificate, client_key,
                 timeout=15, batch_size=8):
        self._host, self._port = _address(endpoint)
        try:
            self._fingerprint = fingerprint(profile)
            if profile["destination"] != destination(endpoint):
                raise EmbeddingError("DESTINATION_MISMATCH")
            self._files = tuple(Path(p) for p in (ca_file, client_certificate, client_key))
        except (InvalidExport, TypeError, ValueError):
            raise EmbeddingError("INVALID_CONFIG") from None
        if (not all(p.is_absolute() for p in self._files)
                or type(batch_size) is not int or not 1 <= batch_size <= BATCH
                or type(timeout) not in (int, float) or not 0 < timeout <= 120 or not math.isfinite(timeout)):
            raise EmbeddingError("INVALID_CONFIG")
        self._profile = profile.copy()
        self._batch = batch_size
        self._timeout = timeout

    @property
    def profile(self):
        return self._profile.copy()

    def _post(self, texts):
        body = json.dumps({"model": self._profile["model"], "input": texts, "encoding_format": "float"},
                          ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ca, cert, key = self._files
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=ca)
            # Refresh file references on each connection. Never prompt a background job.
            context.load_cert_chain(cert, key, password=lambda: b"")
        except (OSError, ValueError):
            raise EmbeddingError("CHECK_TLS_FILES") from None
        connection = http.client.HTTPSConnection(self._host, self._port, timeout=self._timeout, context=context)
        try:
            connection.request("POST", ROUTE, body=body, headers={
                "Content-Type": "application/json", "Accept": "application/json", "Connection": "close",
            })
            with connection.getresponse() as reply:
                result = _response(reply)
            if type(result) is not dict or result.get("model") != self._profile["model"]:
                raise EmbeddingError("MODEL_MISMATCH")
            return ordered(result.get("data"), len(texts), self._profile["dimensions"])
        except ssl.SSLError:
            raise EmbeddingError("TLS_FAILED") from None
        except (InvalidExport, RecursionError, ValueError, OverflowError):
            raise EmbeddingError("INVALID_RESPONSE") from None
        except TimeoutError:
            raise EmbeddingError("GATEWAY_TIMEOUT") from None
        except (OSError, http.client.HTTPException):
            raise EmbeddingError("GATEWAY_UNAVAILABLE") from None
        finally:
            connection.close()

    def _encode(self, texts):
        # Check the complete caller batch before transmitting any part of it.
        if type(texts) is not list or not 1 <= len(texts) <= BATCH:
            raise EmbeddingError("INVALID_INPUT")
        texts = texts.copy()
        maximum = self._profile["max_input_bytes"]
        try:
            for text in texts:
                if (type(text) is not str or len(text) > maximum or not text.strip()
                        or len(text.encode("utf-8")) > maximum):
                    raise EmbeddingError("INVALID_INPUT")
        except UnicodeError:
            raise EmbeddingError("INVALID_INPUT") from None
        vectors = []
        for start in range(0, len(texts), self._batch):
            vectors.extend(self._post(texts[start:start + self._batch]))
        return [{"index": i, "embedding": unpack(raw, self._profile["dimensions"])}
                for i, raw in enumerate(vectors)]

    def documents_for(self, jobs):
        """Obtain the worker callback only for jobs using this exact profile."""
        if getattr(jobs, "profile_sha256", None) != self._fingerprint:
            raise EmbeddingError("PROFILE_MISMATCH")
        return self

    @property
    def profile_sha256(self):
        return self._fingerprint

    def __call__(self, texts):
        return self._encode(texts)

    def query(self, text):
        return {"profile_sha256": self._fingerprint, "embedding": self._encode([text])[0]["embedding"]}

    def probe(self):
        vectors = self._encode(SAMPLES)
        return {"profile_sha256": self._fingerprint, "inputs": len(vectors),
                "dimensions": self._profile["dimensions"], "batch_size": self._batch}


def load_client(path):
    """Read local, trusted settings. The enclosing directory should be private."""
    try:
        config = decode(read_small(Path(path)))
        profile = config.pop("profile")
        if "destination" in profile:
            raise EmbeddingError("INVALID_CONFIG")
        profile["destination"] = destination(config["endpoint"])
        return EmbeddingClient(profile, **config)
    except (OSError, InvalidExport, TypeError, ValueError, AttributeError, KeyError):
        raise EmbeddingError("INVALID_CONFIG") from None


def main():
    try:
        parser = Parser(description=__doc__)
        parser.add_argument("--config", required=True, type=Path)
        result = load_client(parser.parse_args().config).probe()
    except (InvalidExport, EmbeddingError) as exc:
        print(json.dumps({"status": "error", "result": None,
                          "error": {"code": getattr(exc, "code", "INVALID_CONFIG")}}))
        return 1
    print(json.dumps({"status": "ok", "result": result, "error": None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
