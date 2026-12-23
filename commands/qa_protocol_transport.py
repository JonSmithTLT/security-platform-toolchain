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
import functools
import ipaddress
import os
import select
import socket
import ssl
import sys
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
# A handshake gets at least this long, wherever one is made: a target that gets ready must also be reached by its cases, the
# state checks and a replay. A server that hangs takes the connection and then says nothing, and a stop of the job waits for it.
HANDSHAKE_SECONDS = 5.0
# Once a campaign knows how long they take, the next one of a case gets so many times the longest, and at least so many seconds.
# So a target that hangs is noticed sooner. After this many failed tries in a row the next gets the full time again, because the
# target may only have become slower.
HANDSHAKE_TIMES, KNOWN_HANDSHAKE_SECONDS, QUICK_TRIES = 3, 2.0, 3
# After a datagram to a port that was closed just then: how long the kernel may take to say that it was refused.
REFUSAL_SECONDS = 0.05
# The same for another host.
REMOTE_REFUSAL_SECONDS = 0.5
# What waits for less time than this can still be on its way: a target that crashes at once can read it unseen.
UNREAD_SECONDS = 0.01
# What waited when a port closed is known when somebody looked at most this long before.
BLIND_SECONDS = 0.1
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


@functools.lru_cache(maxsize=16)
def is_this_host(host: str) -> bool:
    """Whether an address is one of this network namespace, so that the kernel here knows its sockets."""
    if is_loopback_host(host):
        return True
    try:
        address = socket.gethostbyname(host)
        if ipaddress.ip_address(address).is_unspecified:
            return True
        # The source address of a route does not tell: a second address of an interface is reached from the first.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((address, 0))
    except (OSError, UnicodeError):  # the second: not a possible name
        return False
    return True


@functools.lru_cache(maxsize=16)
def _bound_to(host: str) -> tuple[str, ...]:
    """How the kernel writes the addresses of the sockets that get what is sent to this host. Empty: not known."""
    try:
        address = socket.inet_aton(socket.gethostbyname(host))
    except (OSError, UnicodeError):
        return ()
    word = f"{int.from_bytes(address if any(address) else socket.inet_aton('127.0.0.1'), sys.byteorder):08X}"
    mapped = f"{0:016X}{int.from_bytes(bytes((0, 0, 255, 255)), sys.byteorder):08X}"
    return f"{0:08X}", word, f"{0:032X}", mapped + word, mapped + f"{0:08X}"


def udp_unread(port: int, proc_net: Path | None = None, host: str = "127.0.0.1", peer: int = 0) -> int | None:
    """The bytes that wait in the UDP sockets at this address of this network namespace. None: no socket is open there.

    A socket that is tied to one peer does not count, because it takes nothing from others, unless that is at the port peer.
    0 when the kernel does not tell.
    """
    want, bound, found = f"{port:04X}", _bound_to(host), None
    for name in ("udp", "udp6"):
        try:
            with open((proc_net or PROC_NET) / name, encoding="ascii") as lines:
                next(lines, None)
                for line in lines:
                    fields = line.split(None, 5)
                    address, _, at = fields[1].partition(":")
                    if at == want and (not bound or address in bound) and fields[2].endswith((":0000", f":{peer:04X}")):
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


class HandshakeTimeoutError(TimeoutError):
    """The target took the connection and then did not finish the TLS handshake in time."""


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

    def connect(self, host: str, port: int, seconds: float, opened: Callable[[int], Any] = lambda _port: None, *,
                may_be_elsewhere: bool = False) -> socket.socket:
        """A socket that sends to the target and receives from it, or OSError. For TLS, after the handshake.

        For UDP on this host it is refused when nothing has the port open. Nothing is sent for this. may_be_elsewhere: do not
        do that, because the port can be forwarded to a target in another network namespace.
        opened: called with this end's port once a TCP connection is there, so also when the handshake then fails.
        """
        if self.name == "udp":
            if ":" in host:
                raise socket.gaierror(socket.EAI_FAMILY, "SPT sends UDP over IPv4 only")
            if not may_be_elsewhere and is_this_host(host) and udp_unread(port, host=host) is None:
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
        opened(sock.getsockname()[1])
        if self.name != "tls":
            return sock
        try:
            # On an error it closes the socket itself.
            return _tls_context().wrap_socket(sock, server_hostname=self.server_name or None, suppress_ragged_eofs=False)
        except TimeoutError as exc:
            raise HandshakeTimeoutError(str(exc)) from exc
        except ValueError as exc:  # a name that is none
            sock.close()
            raise OSError(f"the TLS connection cannot be made: {exc}") from exc

    def check(self, host: str, port: int, seconds: float) -> None:
        """OSError unless the target can be reached now."""
        hang_up(self.connect(host, port, self.patience(seconds)))

    def patience(self, seconds: float) -> float:
        """How long to wait for a connection where this long is enough for an answer. A handshake can take longer."""
        return max(seconds, HANDSHAKE_SECONDS) if self.name == "tls" else seconds

    def probes(self, at: str) -> list[dict[str, str]]:
        """What the target saw of a check that went well, for the traffic records. UDP sends nothing."""
        return [] if self.name == "udp" else [{"purpose": "ready", "at": at}]

    def problem(self, exc: OSError | None, port: int) -> str:
        """Why a port is not ready, for a person. Empty when there is nothing to add to that it did not answer."""
        if isinstance(exc, ssl.SSLError):
            reason = "".join(char for char in str(exc.reason or "") if char.isalnum() or char == "_")
            return f"the TLS handshake failed ({reason or type(exc).__name__}). Does the target speak TLS there?"
        if self.name == "tls" and isinstance(exc, TimeoutError) and _tcp_answers(port):
            return f"the port takes connections, but no TLS handshake was finished within {HANDSHAKE_SECONDS:g} s. Does the target speak TLS there?"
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
    if not code and local and udp_unread(port, host=sock.getpeername()[0]) is None:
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
        # The case that was sent last, and the last one that the target is known to have read in full.
        self._last: Case | None = None
        self.read: Case | None = None
        # Whether nothing waited any more when the last case began. Else the target can be at any case since read.
        self.caught_up = True
        # Whether nothing was read since then. Else it is at a later case, and it is not known at which.
        self.exact = False
        # When it was last seen to have read something.
        self.at = 0.0
        # The bytes that were not read when last looked at.
        self.left = 0
        # When something began to wait, and when that was seen last.
        self._waits_since = self._looked = 0.0
        # How long nobody had looked when the port was seen to be closed.
        self._blind = 0.0
        self._asked: Case | None = None
        # Since when nothing was read although something waits, and how many cases were sent since then.
        self._since, self._cases = 0.0, 0

    def sent(self, case: Case) -> None:
        """A message of this case went out. To be called at once: a read is seen as fewer bytes that wait, and the next message
        would hide it."""
        if case != self._last:
            self.caught_up = not self.left
        self._note(udp_unread(self._port), arrived=False)
        self._last = case

    def look(self) -> bool:
        """Note what waits now. False when the port is closed: what waited is then what it was when last looked at."""
        left = udp_unread(self._port)
        if left is None and not self._blind:
            self._blind = time.monotonic() - self._looked
        self._note(left)
        return left is not None

    def _note(self, left: int | None, arrived: bool = True) -> None:
        """arrived: the last message has had the time to get into the socket, so when nothing waits it was read."""
        if left is None:
            return
        self._looked, self._blind = time.monotonic(), 0.0
        if left < self.left:
            self._since, self._cases, self.exact, self.any, self.at = 0.0, 0, False, True, self._looked
        if not left and arrived and self._last is not None and (self.read != self._last or not self.exact):
            self._since, self._cases, self.read, self.exact, self.any, self.at = 0.0, 0, self._last, True, True, self._looked
        if left and (not self.left or left < self.left):
            # After a read, what still waits gets its own time: it can be of the message that the target ends in.
            self._waits_since = self._looked
        self.left = left

    def wait(self, stopping: Callable[[], bool]) -> None:
        """Give the target a moment to read everything that it got."""
        new, self._asked = self._last != self._asked, self._last
        deadline = time.monotonic() + (READ_SECONDS if new else 0)
        while self.look() and self.left:
            now = time.monotonic()
            if now >= deadline or stopping():
                self._since = self._since or now
                self._cases += new
                return
            time.sleep(POLL_SECONDS)

    @property
    def waited(self) -> bool:
        """Something waited for longer than a message takes to be read, when last looked at."""
        return self.left > 0 and self._looked - self._waits_since >= UNREAD_SECONDS

    @property
    def unread(self) -> bool:
        """The target did not take the last messages, although it had the time. Also true once its port is closed, unless it can
        have read them since the last look."""
        return self.waited and self._blind < BLIND_SECONDS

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


class UnusableTargetError(Exception):
    """No connection to this target can come about, however often it is tried."""


def _hopeless(exc: OSError) -> bool:
    """Whether the first connection of a session failed for a reason that stays: a wrong name, or no TLS there."""
    if isinstance(exc, socket.gaierror):
        return exc.errno != socket.EAI_AGAIN
    if isinstance(exc, ssl.SSLError):
        # A server that starts or ends can cut a handshake off.
        return not isinstance(exc, (ssl.SSLEOFError, ssl.SSLZeroReturnError, ssl.SSLSyscallError))
    return isinstance(exc.__cause__, ValueError)


class _Connection:
    """What boofuzz's Target needs. errors: boofuzz's exception module."""

    def __init__(self, errors: Any, transport: Transport, host: str, port: int, *, send_timeout: float, recv_timeout: float) -> None:
        self.host, self.port = host, port
        self._errors, self._transport = errors, transport
        self._send_timeout, self._recv_timeout = send_timeout, recv_timeout
        self._sock: Any = None
        self._connected = self._told = False

    @property
    def info(self) -> str:
        return f"{self.host}:{self.port}"

    def _connect(self, seconds: float, **how: Any) -> None:
        try:
            self._sock = self._transport.connect(self.host, self.port, seconds, **how)
            self._connected = True
        except OSError as exc:
            raise self._not_open(exc) from exc

    def _not_open(self, exc: OSError) -> Exception:
        """The error for a connection that did not come about."""
        if not self._connected:
            why = self._transport.problem(exc, self.port) if isinstance(exc, ssl.SSLError) else ""
            if _hopeless(exc):
                return UnusableTargetError(why or str(exc))
            if not self._told:  # once: boofuzz tries again until its time is up, and does not say why
                self._told = True
                print(f"--- no {self._transport.name} connection yet: {why or exc} ---", flush=True)
        return self._lost(exc, self._errors.BoofuzzTargetConnectionFailedError)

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
        # Whether the target's socket was seen here. Else it can be on another host, or a port that is forwarded.
        self._local = False
        # The last datagram that is known of did not reach a socket of the target.
        self.refused = False
        # Only a datagram can tell whether the target takes any: before the first case, and after a refusal.
        self._ask, self._asked = True, False
        self._own_port = 0

    def _open_here(self, peer: int = 0) -> bool:
        return is_this_host(self.host) and udp_unread(self.port, host=self.host, peer=peer) is not None

    def gone(self) -> bool:
        """Whether the target is known to be gone, for the end of a session. It can have tied its socket to this connection."""
        return self.refused or (self._local and not self._open_here(self._own_port))

    def open(self) -> None:
        """Fails while the target is known to be gone, as with TCP. boofuzz then tries again until its time is up."""
        if self._ask and not self._local and self._open_here():
            self._local, self._ask = True, False
        if self._ask:
            # No socket is seen, or it refuses although one is. So ask with an empty datagram whether it still refuses, from a
            # socket of its own: the case must not get the answer.
            if not self._connected and not self._asked:
                self._asked = True
                print("--- no UDP socket of the target is seen here: asking with an empty datagram whether it is refused ---", flush=True)
            try:
                with self._transport.connect(self.host, self.port, REMOTE_REFUSAL_SECONDS, may_be_elsewhere=True) as sock:
                    sock.send(b"")
                    sock.recv(RECV_BYTES)
            except TimeoutError:
                pass
            except OSError as exc:
                raise self._not_open(exc) from exc
        self._connect(self._send_timeout, may_be_elsewhere=not self._local)
        self._own_port = self._sock.getsockname()[1]
        self.refused = self._ask = False

    def _refused(self) -> None:
        self.refused = True
        self._ask = not self._local or self._open_here()

    def send(self, data: bytes) -> int:
        self.refused = False
        try:
            self._sock.settimeout(self._send_timeout)
            count = self._sock.send(data[:MAX_DATAGRAM])
            code = refused(self._sock, self.port, self._local)
            if code:
                raise OSError(code, "the datagram was refused")
        except OSError as exc:
            self._refused()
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
            self._refused()
            raise self._lost(exc) from exc


class TLSConnection(_Connection):
    # The seconds of the slowest handshake until now, and how many tries failed since the last one.
    _slowest, _failed = 0.0, 0

    def open(self) -> None:
        patience, began = self._transport.patience(0), time.monotonic()
        if self._connected and self._failed < QUICK_TRIES:
            patience = min(patience, max(KNOWN_HANDSHAKE_SECONDS, HANDSHAKE_TIMES * self._slowest))
        self._failed += 1
        self._connect(max(patience, self._recv_timeout))
        self._failed = 0
        self._slowest = max(self._slowest, time.monotonic() - began)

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
