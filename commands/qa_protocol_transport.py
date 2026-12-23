"""How qa-protocol reaches its target: TCP, UDP, or TLS over TCP. For the campaign, the readiness check and the replay.

UDP has no connection, so nothing says that a target is there, that a message arrived or that it was lost. A target may
also leave a message without an answer, which is no failure. On this host the kernel knows more: whether a socket is
open at the port, and how many bytes in it nobody has read yet (udp_unread). A target that stops reading hangs; one that
reads and says nothing does not.

TLS: the fuzzed bytes go inside a connection whose handshake is a normal one. No certificate is checked, because the
target is the program under test and nothing secret is sent to it. DTLS and client certificates are not supported.
"""

from __future__ import annotations

import errno
import ipaddress
import os
import select
import socket
import ssl
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

TRANSPORTS = ("tcp", "udp", "tls")
# The class names in the traffic records. TCP is boofuzz's own.
CONNECTION_CLASSES = {"tcp": "TCPSocketConnection", "udp": "UDPConnection", "tls": "TLSConnection"}
PROC_NET = Path("/proc/net")
# The most that fits into one datagram over IPv4.
MAX_DATAGRAM = 65507
RECV_BYTES = 65536
# A handshake gets at least this long. A server that hangs takes the connection and then says nothing.
HANDSHAKE_SECONDS = 2.0
# After a datagram to a port that was closed just then: how long the kernel may take to say that it was refused.
REFUSAL_SECONDS = 0.05
# What waits for less time than this can still be on its way: a target that crashes at once can read it unseen.
UNREAD_SECONDS = 0.01
# How long the target may take to read a case before the next one is sent. Else a target that is slower than the campaign
# would lose messages, because the kernel drops what does not fit.
READ_SECONDS = 0.5
POLL_SECONDS = 0.002
# The kernel's number for a TCP connection that is over: reset, because this side did not close it.
TCP_CLOSED = 7

Case = tuple[int, str]


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def udp_unread(port: int, proc_net: Path | None = None) -> int | None:
    """The bytes that wait in the UDP sockets at this port of this network namespace. None: no socket is open there.

    A socket that is tied to one peer does not count: it takes nothing from others. 0 when the kernel does not tell.
    """
    want, found = f":{port:04X}", None
    for name in ("udp", "udp6"):
        try:
            with open((proc_net or PROC_NET) / name, encoding="ascii") as lines:
                next(lines, None)
                for line in lines:
                    fields = line.split(None, 5)
                    if fields[1].endswith(want) and fields[2].endswith(":0000"):
                        found = (found or 0) + int(fields[4].partition(":")[2], 16)
        except FileNotFoundError:
            if name == "udp":
                return 0
            # A kernel without IPv6 has no udp6.
        except (OSError, IndexError, ValueError):
            return 0
    return found


class _TlsSocket(ssl.SSLSocket):
    def recv(self, buflen: int = 1024, flags: int = 0) -> bytes:
        """As of a TCP socket: empty when the target closed the connection, an error when it reset it.

        Some versions of Python call both an end without a goodbye. Then the kernel is asked which it was.
        """
        try:
            return super().recv(buflen, flags)
        except ssl.SSLWantReadError:  # only without a timeout to wait for
            raise BlockingIOError(errno.EAGAIN, os.strerror(errno.EAGAIN)) from None
        except ssl.SSLEOFError:
            if self.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] == TCP_CLOSED:
                raise ConnectionResetError(errno.ECONNRESET, os.strerror(errno.ECONNRESET)) from None
            return b""


def _tls_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.sslsocket_class = _TlsSocket
    # Else OpenSSL 3 answers an end without a goodbye with an alert, which a closed port resets.
    context.options |= getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class Transport(NamedTuple):
    name: str = "tcp"
    # The name that a TLS client asks for (SNI). Empty: none.
    server_name: str = ""

    def connect(self, host: str, port: int, seconds: float) -> socket.socket:
        """A socket that sends to the target and receives from it, or OSError. For TLS, after the handshake.

        For UDP on this host it is refused when nothing has the port open. Nothing is sent for this.
        """
        if self.name == "udp":
            if is_loopback_host(host) and udp_unread(port) is None:
                raise ConnectionRefusedError(f"no UDP socket is open at port {port}")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.settimeout(seconds)
                # With a fixed peer the kernel reports a refused datagram, and drops what others send.
                sock.connect((host, port))
            except BaseException:
                sock.close()
                raise
            return sock
        sock = socket.create_connection((host, port), timeout=seconds)
        if self.name != "tls":
            return sock
        try:
            # On an error it closes the socket itself.
            return _tls_context().wrap_socket(sock, server_hostname=self.server_name or None, suppress_ragged_eofs=False)
        except ValueError as exc:  # a name that is none
            sock.close()
            raise OSError(f"the TLS connection cannot be made: {exc}") from exc

    def check(self, host: str, port: int, seconds: float) -> None:
        """OSError unless the target can be reached now."""
        hang_up(self.connect(host, port, max(seconds, HANDSHAKE_SECONDS) if self.name == "tls" else seconds))

    def probes(self, at: str) -> list[dict[str, str]]:
        """What the target saw of a check that went well, for the traffic records. UDP sends nothing."""
        return [] if self.name == "udp" else [{"purpose": "ready", "at": at}]

    def problem(self, exc: OSError | None, port: int) -> str:
        """Why a port is not ready, for a person. Empty when there is nothing to add to that it did not answer."""
        if isinstance(exc, ssl.SSLError):
            reason = "".join(char for char in str(exc.reason or "") if char.isalnum() or char == "_")
            return f"the TLS handshake failed ({reason or type(exc).__name__}). Does the target speak TLS there?"
        if self.name == "tls" and isinstance(exc, TimeoutError) and _tcp_answers(port):
            return "the port takes connections, but no TLS handshake was finished. Does the target speak TLS there?"
        if self.name == "udp" and _tcp_answers(port):
            return "a TCP port of that number answers, so --transport tcp or tls may be meant"
        if self.name != "udp" and (PROC_NET / "udp").exists() and udp_unread(port) is not None:
            return "a UDP socket is open at that port, so --transport udp may be meant"
        return ""


TCP = Transport()


def _tcp_answers(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.25).close()
    except OSError:
        return False
    return True


def hang_up(sock: socket.socket) -> None:
    """Close a connection as an orderly client does: with TLS, say so first. Never waits."""
    if isinstance(sock, ssl.SSLSocket):
        try:
            sock.settimeout(0)
            sock.unwrap()
        except (OSError, ValueError):
            pass  # the message is out, and the target's own is not waited for
    sock.close()


def refused(sock: socket.socket, port: int, local: bool) -> int:
    """The error number when a datagram that this UDP socket has just sent was refused, else 0: nobody will read it.

    Not every datagram to a target that is dying is refused: while its socket is open, the kernel takes them.
    """
    code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if not code and local and udp_unread(port) is None:
        # Closed just before the datagram came, which the kernel says soon, or just after it.
        events = select.poll()
        events.register(sock, 0)
        if events.poll(REFUSAL_SECONDS * 1000):
            code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    return code


def wait_until_read(port: int, seconds: float = READ_SECONDS, given_up: Callable[[], bool] = lambda: False) -> bool:
    """Whether a UDP target of this host read all that it got, within this time. Else more messages could be lost."""
    deadline = time.monotonic() + seconds
    while left := udp_unread(port):
        if time.monotonic() >= deadline or given_up():
            return False
        time.sleep(POLL_SECONDS)
    return left is not None


class UdpReads:
    """Watches whether a UDP target takes the messages out of its socket. Sends nothing.

    A single-threaded server that hangs stops reading: the message that it read last is the one that it hangs in. A server
    that reads on while another thread of it hangs is not seen here.
    """

    def __init__(self, port: int) -> None:
        self._port = port
        # Whether any target of this session has read a message. One that never does is no target that hangs.
        self.any = False
        self.new_target()

    def new_target(self) -> None:
        # The last case that the target is known to have read in full.
        self.read: Case | None = None
        # The bytes that were not read when last looked at.
        self.left = 0
        # When something began to wait, and when that was seen last.
        self._waits_since = self._looked = 0.0
        self._asked: Case | None = None
        # Since when nothing was read although something waits, and how many cases were sent since then.
        self._since, self._cases = 0.0, 0

    def look(self) -> bool:
        """Note what waits now. False when the port is closed: what waited is then what it was when last looked at."""
        left = udp_unread(self._port)
        if left is None:
            return False
        if left < self.left:  # it reads, but slowly: which case it is at is not known
            self._since, self._cases, self.read, self.any = 0.0, 0, None, True
        self._looked = time.monotonic()
        if left and not self.left:
            self._waits_since = self._looked
        self.left = left
        return True

    def wait(self, last: Case, stopping: Callable[[], bool]) -> None:
        """Give the target a moment to read everything up to this case, which was sent last."""
        new, self._asked = last != self._asked, last
        deadline = time.monotonic() + (READ_SECONDS if new else 0)
        while self.look():
            now = time.monotonic()
            if not self.left:
                self.read, self.any = last, True
                return
            if now >= deadline or stopping():
                self._since = self._since or now
                self._cases += new
                return
            time.sleep(POLL_SECONDS)

    @property
    def unread(self) -> bool:
        """The target did not take the last messages, although it had the time. Also true once its port is closed."""
        return self.left > 0 and self._looked - self._waits_since >= UNREAD_SECONDS

    @property
    def stuck(self) -> bool:
        return self._since > 0

    def hangs(self, seconds: float, cases: int) -> bool:
        """Whether the target read nothing for this long, in which it got so many cases."""
        return self.any and self.stuck and self._cases >= cases and time.monotonic() - self._since >= seconds


# --------------------------------------------------------------------------------------------------
# The connections of a campaign, in the place of boofuzz's own. Theirs need a bound port for UDP and do not see a refused
# datagram; for TLS, their handshake never ends when the target says nothing, and an alert of the target fails the case.
# --------------------------------------------------------------------------------------------------


class _Connection:
    """What boofuzz's Target needs. errors: boofuzz's exception module."""

    def __init__(self, errors: Any, transport: Transport, host: str, port: int, *, send_timeout: float, recv_timeout: float) -> None:
        self.host, self.port = host, port
        self._errors, self._transport = errors, transport
        self._send_timeout, self._recv_timeout = send_timeout, recv_timeout
        self._sock: Any = None

    @property
    def info(self) -> str:
        return f"{self.host}:{self.port}"

    def _connect(self, seconds: float) -> None:
        try:
            self._sock = self._transport.connect(self.host, self.port, seconds)
        except OSError as exc:
            raise self._lost(exc, self._errors.BoofuzzTargetConnectionFailedError) from exc

    def _lost(self, exc: OSError, kind: Any = None) -> Exception:
        """boofuzz's error for a connection that is lost. By default that alone does not fail a case, as with TCP."""
        error = (kind or self._errors.BoofuzzTargetConnectionReset)(str(exc))
        error.socket_errno = exc.errno or 0
        return error

    def close(self) -> None:
        if self._sock is not None:
            hang_up(self._sock)


class UDPConnection(_Connection):
    """One socket for each case. A message is one datagram, and so is an answer."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._local = is_loopback_host(self.host)
        # The last datagram that is known of did not reach a socket of the target.
        self.refused = False

    def open(self) -> None:
        self._connect(self._send_timeout)

    def send(self, data: bytes) -> int:
        self.refused = False
        try:
            self._sock.settimeout(self._send_timeout)
            count = self._sock.send(data[:MAX_DATAGRAM])
            code = refused(self._sock, self.port, self._local)
            if code:
                raise OSError(code, "the datagram was refused")
        except OSError as exc:
            self.refused = True
            raise self._lost(exc) from exc
        return count

    def recv(self, max_bytes: int) -> bytes:
        """One datagram, in full: the rest of a longer one would be lost. Empty when none came in time."""
        if self.refused:
            raise self._lost(ConnectionRefusedError(errno.ECONNREFUSED, "the datagram was refused"))
        try:
            self._sock.settimeout(self._recv_timeout)
            return self._sock.recv(max(max_bytes, RECV_BYTES))
        except TimeoutError:
            return b""
        except OSError as exc:
            self.refused = True
            raise self._lost(exc) from exc


class TLSConnection(_Connection):
    def open(self) -> None:
        self._connect(max(HANDSHAKE_SECONDS, self._recv_timeout))

    def send(self, data: bytes) -> int:
        """All or an error: how much of a message that was cut off had left is not known."""
        if not data:
            return 0  # TLS would send a record without data
        try:
            self._sock.settimeout(self._send_timeout)
            self._sock.sendall(data)
        except OSError as exc:
            raise self._lost(exc) from exc
        return len(data)

    def recv(self, max_bytes: int) -> bytes:
        try:
            self._sock.settimeout(self._recv_timeout)
            return self._sock.recv(max_bytes)
        except TimeoutError:
            return b""
        except OSError as exc:  # also an alert of the target
            raise self._lost(exc) from exc


def connection(boofuzz: Any, transport: Transport, host: str, port: int, options: dict[str, float]) -> Any:
    """The connection of a campaign's target."""
    if transport.name == "tcp":
        return boofuzz.TCPSocketConnection(host, port, **options)
    kind = UDPConnection if transport.name == "udp" else TLSConnection
    return kind(boofuzz.exception, transport, host, port, **options)
