"""Offline tests for UDP and TLS targets: the connections, a UDP target's hangs, and their replays."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import qa_protocol  # noqa: E402
import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_hangs as qph  # noqa: E402
import qa_protocol_record as qpr  # noqa: E402
import qa_protocol_replay as qprp  # noqa: E402
import qa_protocol_state as qps  # noqa: E402
import qa_protocol_target as qpt  # noqa: E402
import qa_protocol_transport as qpx  # noqa: E402
import qa_protocol_watch as qpw  # noqa: E402
import qa_tools  # noqa: E402
import test_qa_protocol_replay as of_replay  # noqa: E402
from test_qa_protocol_record import Command, records  # noqa: E402
from test_qa_protocol_target import Client, Clock, Watched, report  # noqa: E402

pytestmark = pytest.mark.skipif(not Path("/proc/net/udp").exists(), reason="Linux tells what a UDP socket has not read")

UDP, TLS = qpx.Transport("udp"), qpx.Transport("tls")
OPTIONS = {"send_timeout": 0.5, "recv_timeout": 0.3}


class Reset(Exception):
    pass


class Failed(Exception):
    pass


BOOFUZZ = types.SimpleNamespace(
    exception=types.SimpleNamespace(BoofuzzTargetConnectionReset=Reset, BoofuzzTargetConnectionFailedError=Failed),
    TCPSocketConnection=lambda *args, **options: ("boofuzz's own", args, options))


@pytest.fixture(scope="session")
def server_context(tmp_path_factory):
    """A TLS server's context, with a key that is made for this run only."""
    folder = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(folder / "key.pem"), "-out",
                    str(folder / "cert.pem"), "-days", "2", "-subj", "/CN=test"], check=True, capture_output=True, timeout=60)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    return context


@pytest.fixture
def udp():
    """A bound UDP socket that nobody reads unless the test does. No server of another test has its number for TCP."""
    with socket.socket() as held, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # Bound and not listening: a connection to it is refused.
        held.bind(("127.0.0.1", 0))
        sock.bind(held.getsockname())
        sock.settimeout(2)
        yield sock


@pytest.fixture
def tcp():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(5)
        yield sock


def port_of(sock):
    return sock.getsockname()[1]


def connected(transport, port):
    conn = qpx.connection(BOOFUZZ, transport, "127.0.0.1", port, OPTIONS)
    conn.open()
    return conn


def in_thread(work, *args):
    thread = threading.Thread(target=work, args=args, daemon=True)
    thread.start()
    return thread


# --------------------------------------------------------------------------------------------------
# The connections.
# --------------------------------------------------------------------------------------------------


def test_tcp_still_uses_boofuzz_s_own_connection():
    assert qpx.connection(BOOFUZZ, qpx.TCP, "127.0.0.1", 9, OPTIONS) == ("boofuzz's own", ("127.0.0.1", 9), OPTIONS)


def test_the_kernel_says_what_a_udp_target_has_not_read(udp):
    port = port_of(udp)
    assert qpx.udp_unread(port) == 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(b"hello", ("127.0.0.1", port))
        assert qpx.udp_unread(port) > 0
        udp.recv(100)
        assert qpx.udp_unread(port) == 0
        # A socket that is tied to one peer is a client, not a target.
        client.connect(("127.0.0.1", port))
        assert qpx.udp_unread(port_of(client)) is None
    udp.close()
    assert qpx.udp_unread(port) is None


def test_a_kernel_that_does_not_tell_is_no_closed_port(tmp_path):
    assert qpx.udp_unread(9, tmp_path) == 0
    (tmp_path / "udp").write_text("header\nbroken\n")
    assert qpx.udp_unread(9, tmp_path) == 0
    (tmp_path / "udp").write_text("header\n")
    (tmp_path / "udp6").write_text("header\n 1: 00000000:0009 00000000:0000 07 00000000:00000010 rest\n")
    assert qpx.udp_unread(9, tmp_path) == 16 and qpx.udp_unread(10, tmp_path) is None


def test_the_readiness_check_of_udp_sends_nothing(udp):
    UDP.check("127.0.0.1", port_of(udp), 0.2)
    assert qpx.udp_unread(port_of(udp)) == 0 and UDP.probes("now") == [] and TLS.probes("now") == [{"purpose": "ready", "at": "now"}]
    port = port_of(udp)
    udp.close()
    with pytest.raises(ConnectionRefusedError):
        UDP.check("127.0.0.1", port, 0.2)


def test_a_udp_message_without_an_answer_is_a_silence_and_no_error(udp):
    conn = connected(UDP, port_of(udp))
    assert conn.send(b"A") == 1 and conn.recv(100) == b"" and not conn.refused
    data, peer = udp.recvfrom(100)
    # An answer is one datagram, and none of it is lost when it is longer than boofuzz asks for.
    udp.sendto(b"x" * 30000, peer)
    assert data == b"A" and conn.recv(10) == b"x" * 30000
    # An answer of somebody else is not taken for the target's.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.sendto(b"no", peer)
    assert conn.recv(100) == b""
    conn.close()


def test_a_udp_message_is_cut_at_what_a_datagram_can_hold(udp):
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    conn = connected(UDP, port_of(udp))
    assert conn.send(b"y" * 70000) == qpx.MAX_DATAGRAM and len(udp.recv(70000)) == qpx.MAX_DATAGRAM
    assert conn.send(b"") == 0 and udp.recv(10) == b""
    conn.close()


def test_a_datagram_to_a_closed_port_is_refused_and_lost(udp):
    conn = connected(UDP, port_of(udp))
    udp.close()
    with pytest.raises(Reset) as caught:
        conn.send(b"A")
    assert conn.refused and caught.value.socket_errno
    with pytest.raises(Reset):
        conn.recv(10)
    conn.close()
    with pytest.raises(Failed):
        conn.open()


def test_a_udp_target_of_another_host_is_gone_until_it_takes_datagrams_again(udp, monkeypatch):
    monkeypatch.setattr(qpx, "is_this_host", lambda _host: False)
    monkeypatch.setattr(qpx, "REMOTE_REFUSAL_SECONDS", 0.1)
    port, conn = port_of(udp), connected(UDP, port_of(udp))
    udp.close()
    with pytest.raises(Reset):
        conn.send(b"A")
        conn.recv(10)
    for _ in range(2):  # so boofuzz tries again, and no case is spent on a closed port
        conn.close()
        with pytest.raises(Failed):
            conn.open()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as back:
        back.bind(("127.0.0.1", port))
        conn.close()
        conn.open()
        assert conn.send(b"A") == 1 and not conn.refused
    conn.close()


def test_a_second_address_of_an_interface_is_one_of_this_host(monkeypatch):
    monkeypatch.setattr(qpx, "is_loopback_host", lambda _host: False)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.2", 9))
        assert sock.getsockname()[0] == "127.0.0.1"  # as with any second address, the first one is the source
    assert qpx.is_this_host.__wrapped__("127.0.0.2")
    assert not qpx.is_this_host.__wrapped__("203.0.113.1")
    assert not qpx.is_this_host.__wrapped__("a..b") and not qpx._bound_to("a..b")


def test_an_address_of_this_host_that_is_not_loopback_can_be_looked_at(udp):
    port = port_of(udp)
    udp.close()
    assert not qpx.is_this_host("203.0.113.1") and qpx.is_this_host("0.0.0.0")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with contextlib.suppress(OSError):  # a machine without a network has only loopback
            sock.connect(("203.0.113.1", 9))
            assert qpx.is_this_host(sock.getsockname()[0])
    with pytest.raises(ConnectionRefusedError):
        UDP.check("0.0.0.0", port, 0.1)


def test_a_udp_port_that_is_forwarded_is_used_although_no_socket_is_seen(udp, monkeypatch):
    monkeypatch.setattr(qpx, "udp_unread", lambda _port, **_more: None)
    monkeypatch.setattr(qpx, "REMOTE_REFUSAL_SECONDS", 0.05)
    conn = connected(UDP, port_of(udp))
    conn.send(b"A")
    conn.close()
    conn.open()
    conn.send(b"B")
    assert [udp.recv(10) for _ in range(3)] == [b"", b"A", b"B"] and not conn.gone()  # it is asked once
    conn.close()


def test_no_case_is_spent_on_a_udp_target_that_is_not_there(udp):
    port = port_of(udp)
    udp.close()
    conn = qpx.connection(BOOFUZZ, UDP, "127.0.0.1", port, OPTIONS)
    for _ in range(2):
        with pytest.raises(Failed):
            conn.open()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as late:
        late.bind(("127.0.0.1", port))
        late.settimeout(0.05)
        conn.open()
        with pytest.raises(TimeoutError):
            late.recv(10)  # its socket is seen, so nothing is asked
    conn.close()


def test_the_question_whether_a_udp_target_is_back_is_no_part_of_a_case(udp, monkeypatch):
    monkeypatch.setattr(qpx, "is_this_host", lambda _host: False)
    monkeypatch.setattr(qpx, "REMOTE_REFUSAL_SECONDS", 0.05)
    conn = connected(UDP, port_of(udp))
    conn._ask = True
    conn.open()
    _asked, asker = udp.recvfrom(10)
    conn.send(b"A")
    _case, client = udp.recvfrom(10)
    assert asker != client  # a late answer goes nowhere
    conn.close()


def test_a_udp_server_that_ties_its_socket_to_the_connection_is_not_gone(udp):
    conn = connected(UDP, port_of(udp))
    conn.send(b"A")
    udp.connect(udp.recvfrom(10)[1])
    assert not conn.gone()
    udp.close()
    assert conn.gone()
    conn.close()


def test_a_udp_target_that_ends_in_the_last_case_is_gone(udp):
    conn = connected(UDP, port_of(udp))
    conn.send(b"A")
    assert not conn.gone()
    udp.recv(10)
    udp.close()
    assert conn.recv(10) == b"" and conn.gone() and not conn.refused
    conn.close()


def test_a_udp_target_that_ctrl_c_can_have_ended_did_not_end_of_a_case(udp):
    conn = connected(UDP, port_of(udp))
    conn.send(b"A")
    udp.recv(10)
    udp.close()
    assert qa_protocol._target_gone(conn, None, 60) and qa_protocol._target_gone(conn, 59.7, 60)
    assert not qa_protocol._target_gone(conn, 20.0, 60) and not qa_protocol._target_gone("boofuzz's own", None, 60)
    conn.refused = True
    assert qa_protocol._target_gone(conn, 20.0, 60)
    conn.close()


def test_a_udp_socket_at_another_address_is_not_the_target(tmp_path):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("127.0.0.2", 0))
        port = port_of(other)
        with pytest.raises(ConnectionRefusedError):
            UDP.check("127.0.0.1", port, 0.1)
        UDP.check("127.0.0.2", port, 0.1)
    head = "  sl  local_address rem_address st tx_queue rx_queue\n"
    (tmp_path / "udp").write_text(head)
    for address, seen in (("0" * 32, 5), ("0000000000000000FFFF00000100007F", 5), ("00000000000000000000000001000000", None)):
        (tmp_path / "udp6").write_text(f"{head}  1: {address}:0009 {'0' * 32}:0000 07 00000000:00000005\n")
        assert qpx.udp_unread(9, tmp_path) == seen


def test_a_udp_target_that_refuses_although_a_socket_is_open_is_not_there(udp, monkeypatch):
    conn = connected(UDP, port_of(udp))
    udp.close()
    monkeypatch.setattr(qpx, "udp_unread", lambda _port, **_more: 0)  # such as one that takes only IPv6
    with pytest.raises(Reset):
        conn.send(b"A")
        conn.recv(10)
    conn.close()
    with pytest.raises(Failed):
        conn.open()


def test_a_udp_target_that_dies_of_the_message_refuses_nothing(udp):
    conn = connected(UDP, port_of(udp))
    dies = in_thread(lambda: (udp.recv(10), udp.close()))
    assert conn.send(b"ABORT") == 5
    dies.join()
    # The kernel reports only datagrams that came to a closed port. This one was read, so the end comes from the engine.
    assert conn.recv(10) == b"" and not conn.refused
    conn.close()


def serve_tls(listener, context, work):
    def _serve():
        with contextlib.suppress(OSError):
            conn = listener.accept()[0]
            with context.wrap_socket(conn, server_side=True) as inside:
                work(inside)
    return in_thread(_serve)


def test_tls_messages_go_inside_the_connection(tcp, server_context):
    got = []

    def _echo(conn):
        while data := conn.recv(100):
            got.append(data)
            conn.sendall(b"re:" + data)
    server = serve_tls(tcp, server_context, _echo)
    conn = connected(TLS, port_of(tcp))
    assert conn.send(b"\x00A") == 2 and conn.recv(100) == b"re:\x00A" and conn.send(b"") == 0 and conn.recv(100) == b""
    began = time.monotonic()
    conn.close()
    server.join(2)
    assert got == [b"\x00A"] and not server.is_alive() and time.monotonic() - began < 1


def test_the_server_name_is_asked_for(tcp, server_context):
    asked = []
    server_context.sni_callback = lambda _sock, name, _context: asked.append(name)
    try:
        for transport in (TLS, qpx.Transport("tls", "db.example")):
            server = serve_tls(tcp, server_context, lambda conn: conn.recv(1))
            transport.check("127.0.0.1", port_of(tcp), 1)
            server.join(2)
    finally:
        server_context.sni_callback = None
    assert asked == [None, "db.example"]
    with pytest.raises(OSError):
        qpx.Transport("tls", ".bad.").check("127.0.0.1", port_of(tcp), 1)


def test_a_server_that_hangs_ends_the_handshake_in_time(tcp, monkeypatch):
    monkeypatch.setattr(qpx, "HANDSHAKE_SECONDS", 0.3)
    began = time.monotonic()
    with pytest.raises(Failed):
        connected(TLS, port_of(tcp))
    assert time.monotonic() - began < 2


@pytest.mark.parametrize("how", ["alert", "reset"])
def test_a_lost_tls_connection_is_a_reset_like_with_tcp(tcp, server_context, how):
    def _end(conn):
        conn.recv(10)
        if how == "reset":
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            conn.close()
        else:  # bytes that are no record
            with socket.socket(fileno=os.dup(conn.fileno())) as raw:
                raw.sendall(b"\x15\x03\x03\x00\x02\x02\x28 no record")
    server = serve_tls(tcp, server_context, _end)
    conn = connected(TLS, port_of(tcp))
    conn.send(b"A")
    server.join(2)
    with pytest.raises(Reset):
        conn.recv(10)
    conn.close()


@pytest.mark.parametrize("goodbye", [True, False])
def test_a_tls_connection_that_the_target_closes_is_an_end_without_an_error(tcp, server_context, goodbye):
    def _end(conn):
        conn.recv(10)
        if goodbye:
            conn.settimeout(0)
            with contextlib.suppress(OSError):
                conn.unwrap()
        conn.close()
    server = serve_tls(tcp, server_context, _end)
    conn = connected(TLS, port_of(tcp))
    conn.send(b"A")
    server.join(2)
    assert conn.recv(10) == b""
    conn.close()


def test_a_port_of_another_kind_gets_a_hint(tcp, udp, monkeypatch):
    monkeypatch.setattr(qpx, "HANDSHAKE_SECONDS", 0.3)
    with pytest.raises(OSError) as caught:
        UDP.check("127.0.0.1", port_of(tcp), 0.2)
    assert "--transport tcp or tls" in UDP.problem(caught.value, port_of(tcp))
    with pytest.raises(OSError) as caught:
        TLS.check("127.0.0.1", port_of(udp), 0.2)
    assert "--transport udp" in TLS.problem(caught.value, port_of(udp))
    tcp.accept()[0].close()  # that question
    # A server that waits for the client to end its line, and one that speaks first.
    with pytest.raises(TimeoutError) as caught:
        TLS.check("127.0.0.1", port_of(tcp), 0.2)
    assert "Does the target speak TLS there?" in TLS.problem(caught.value, port_of(tcp))
    for _ in range(2):
        tcp.accept()[0].close()
    in_thread(lambda: tcp.accept()[0].sendall(b"220 hello\r\n"))
    with pytest.raises(OSError) as caught:
        TLS.check("127.0.0.1", port_of(tcp), 1)
    assert "Does the target speak TLS there?" in TLS.problem(caught.value, port_of(tcp))
    udp.close()
    assert qpx.TCP.problem(None, 1) == ""


# --------------------------------------------------------------------------------------------------
# A UDP target in a campaign: what is a hang, and what is not.
# --------------------------------------------------------------------------------------------------


class Queue:
    """A UDP target as the kernel shows it. It reads all, unless it hangs or was closed."""

    def __init__(self):
        self.unread, self.hangs, self.open, self.slow = 0, False, True, 0.0
        self._until = 0.0

    def send(self, line=b"m", hangs=False):
        if not self.open:
            return
        if self.hangs:
            self.unread += 1000
            return
        self.unread, self._until = self.unread + 1000 * bool(self.slow), Clock.now + self.slow
        self.hangs = hangs

    def __call__(self, _port):
        if not self.open:
            return None
        if not self.hangs and Clock.now >= self._until:
            self.unread = 0
        return self.unread


class UdpClient(Client):
    def __init__(self, queue, **settings):
        super().__init__(transport=UDP, silence_seconds=30, **settings)
        self.queue = queue

    def start(self, why, port):
        self.queue.unread, self.queue.hangs, self.queue.open = 0, False, True
        return super().start(why, port)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A campaign over UDP, where each case that gets no answer waits two seconds for one."""
    Clock.now = 1000.0

    def sleep(seconds):
        Clock.now += seconds

    fake = types.SimpleNamespace(monotonic=lambda: Clock.now, sleep=sleep)
    monkeypatch.setattr(qpw, "time", fake)
    monkeypatch.setattr(qpx, "time", fake)
    monkeypatch.setattr(qpw, "listens", lambda _port: pytest.fail("a UDP port does not listen"))
    queue = Queue()
    monkeypatch.setattr(qpx, "udp_unread", queue)
    job = Watched(tmp_path, "a", UdpClient(queue), resume=False)

    def case(answer=b"", hangs=False, dies=None, lost=False, values=None):
        def _during():
            if not lost:
                queue.send(hangs=hangs)
            if dies is not None:
                queue.open = False
                job.client.dies(dies)
                job.wire.error = None  # the datagram went out
            job.wire.reply = b"" if queue.hangs else answer
            Clock.now += 0 if job.wire.reply else 2
        return job.fuzz(answer, during=_during, values=values)
    return types.SimpleNamespace(job=job, queue=queue, case=case, tmp_path=tmp_path)


def test_a_udp_target_that_never_answers_neither_hangs_nor_ends(world):
    for _ in range(100):
        world.case()
    assert (world.job.client.asked, world.job.ends()) == ([], [])


def test_udp_messages_that_got_lost_are_no_hang(world):
    world.case(b"OK")
    for number in range(100):
        world.case(lost=number % 2 == 0)
    assert (world.job.client.asked, world.job.ends()) == ([], [])


def test_a_slow_udp_target_is_waited_for_and_does_not_hang(world):
    world.queue.slow = 0.4
    for _ in range(60):
        world.case(b"OK")
    assert world.job.client.asked == []
    # Slower than the campaign waits: it reads on, so it does not hang either.
    world.queue.slow = 2.2
    for _ in range(60):
        world.case()
    assert world.job.client.asked == []


def test_a_very_slow_udp_target_reads_on_although_as_much_waits_as_before(world, monkeypatch):
    done = []  # when each message is read: one in five seconds, and a case comes every two
    def _send(data):
        done.append(max(Clock.now, done[-1] if done else 0) + 5)
        return len(data)
    monkeypatch.setattr(world.job.wire, "send", _send)
    monkeypatch.setattr(qpx, "udp_unread", lambda _port: 1000 * sum(at > Clock.now for at in done))
    for _ in range(60):
        world.case(lost=True)  # by the queue of the other tests
    assert world.job.client.asked == []


def test_a_read_that_is_seen_only_as_an_empty_socket_is_known(monkeypatch):
    waits = iter([700, 700, 0, None, None])
    monkeypatch.setattr(qpx, "udp_unread", lambda _port: next(waits))
    reads = qpx.UdpReads(9)
    reads.sent((200, "m"))
    assert [reads.look() for _ in range(4)] == [True, True, False, False]
    assert reads.read == (200, "m") and reads.exact and not reads.unread


def test_a_second_message_does_not_hide_that_the_first_was_read(monkeypatch):
    clock, waits = types.SimpleNamespace(monotonic=lambda: clock.now, now=100.0), types.SimpleNamespace(left=0)
    monkeypatch.setattr(qpx, "time", clock)
    monkeypatch.setattr(qpx, "udp_unread", lambda _port: waits.left)
    reads = qpx.UdpReads(9)
    for left in (700, 300):  # a message that is seen before the target reads it, then the next one, shorter
        waits.left = left
        reads.sent((10, "m"))
        clock.now += 1
    waits.left = None  # it read that one and ended
    assert not reads.look() and not reads.unread


def test_a_udp_target_that_ends_with_several_cases_unread_leaves_the_range(world, monkeypatch):
    monkeypatch.setattr(qpx, "READ_SECONDS", 0.0)
    monkeypatch.setattr(qpx, "UNREAD_SECONDS", 1e9)  # it read a part just before its end
    known = world.case()
    left = [0]
    monkeypatch.setattr(qpx, "udp_unread", lambda _port, **_more: left[0] if world.queue.open else None)
    for waits in (700, 1400):
        left[0] = waits
        world.case(lost=True)
    left[0] = 700
    last = world.case(lost=True, dies=134)
    end, = world.job.ends()
    assert end[:3] == ("silent", known, last)


def test_what_a_udp_target_can_have_read_while_nobody_looked_is_not_called_unread(monkeypatch):
    clock, waits = types.SimpleNamespace(monotonic=lambda: clock.now, now=100.0), types.SimpleNamespace(left=700)
    monkeypatch.setattr(qpx, "time", clock)
    monkeypatch.setattr(qpx, "udp_unread", lambda _port: waits.left)
    for pause, unread in ((0.02, True), (2.0, False)):
        reads, waits.left = qpx.UdpReads(9), 700
        reads.sent((10, "m"))
        clock.now += 0.5
        reads.look()
        clock.now += pause  # such as the time that a case waits for an answer
        waits.left = None
        assert not reads.look() and not reads.look() and reads.unread == unread


def test_a_udp_target_that_ends_in_a_lead_message_leaves_its_case_as_the_last(world):
    world.case()
    last = world.case()
    world.job.watch._follow()
    world.job.watch._reads.read, world.job.watch._reads.caught_up = (last + 1, "kv:[kv.key:3]"), False
    world.job.watch._count(qpf.end_rule(134, False), 134)
    end, = world.job.ends()
    assert end[:3] == ("silent", last, last + 1)


def test_a_udp_target_that_answered_all_and_ends_in_a_lead_message_leaves_only_that_case(world):
    for _ in range(5):
        last = world.case(b"OK")
    world.job.watch._reads.read = (last + 1, "kv:[kv.key:3]")
    world.job.watch._count(qpf.end_rule(134, False), 134)
    end, = world.job.ends()
    assert end[:3] == ("silent", last + 1, last + 1)


def test_a_udp_target_that_was_stuck_before_the_last_message_leaves_the_range(world):
    known = world.case()
    last = world.case()
    reads = world.job.watch._reads
    reads.read, reads.caught_up, reads.left, reads._blind = (known, "kv:[kv.key:1]"), True, 700, 2.0
    reads._waits_since, reads._looked = Clock.now - 4, Clock.now - 2
    world.job.watch._count(qpf.end_rule(134, False), 134)
    end, = world.job.ends()
    assert end[:3] == ("silent", known, last) and not reads.unread and reads.waited


def test_an_answered_case_is_only_named_as_the_one_before_the_range(world):
    known = world.case(b"OK")
    last = world.case()
    reads = world.job.watch._reads
    reads.read, reads.left, reads._blind, reads._waits_since, reads._looked = (known, "m"), 700, 2.0, Clock.now - 4, Clock.now - 2
    world.job.watch._count(qpf.end_rule(134, False), 134)
    end, = world.job.ends()
    assert end[:3] == ("silent", last, last)
    finding, = report(world.tmp_path, world.job.end()[0])
    assert f"case-{last:04d} or the case before it" in finding["message"]


def test_what_a_udp_target_read_is_noted_before_each_message_of_a_case(world):
    world.case()
    seen, look = [], world.job.watch._reads.look
    world.job.watch._reads.look = lambda: seen.append(world.queue.unread) or look()
    world.job.session.transmit_normal()
    world.job.session.transmit_fuzz()
    assert len(seen) == 2


def test_the_last_sign_of_life_of_a_udp_target_is_what_it_read(world):
    for _ in range(50):
        world.case()
    assert Clock.now - world.job.watch._last_byte < 5


def test_a_udp_target_that_stops_reading_hangs_at_the_message_that_it_read_last(world):
    for _ in range(3):
        world.case(b"OK")
    stuck = world.case(hangs=True)
    while not world.job.client.asked:
        last = world.case()
        assert last < stuck + 40
    assert world.job.client.asked == ["not_answering"] and last - stuck >= qpw.SILENT_CASES - 1
    (basis, first, end_case, start), = world.job.ends()
    assert (basis, first, start) == ("silent", stuck, 1) and end_case in (last, last - 1)
    world.case(b"OK")
    counts, _copied = world.job.end()
    finding, = report(world.tmp_path, counts)
    assert finding["rule_id"] == qpf.NOT_ANSWERING_RULE and finding["attribution"]["unread_after"] is True
    assert f"The target read case-{stuck:04d}, but not all messages after it" in finding["message"]


def test_a_udp_target_that_never_read_anything_is_not_called_hanging(world):
    world.queue.hangs = True
    for _ in range(100):
        world.case()
    assert world.job.client.asked == []


def test_a_crash_over_udp_names_the_case_that_was_read(world):
    world.case(b"OK")
    for _ in range(5):
        world.case()  # read, and not answered
    index = world.case(dies=134)
    world.case(b"OK")
    # With TCP, six unanswered cases would all be suspects. Here five of them were seen to be read, and it lived on.
    assert world.job.client.asked == ["target_died"] and world.job.ends() == [("in_flight", index, index, 1)]


def test_values_that_stop_a_udp_target_are_given_up(world):
    good = 0
    for number in range(120):
        values = {"kv.verb": 2 if number % 3 == 0 else 1, "kv.arg": number}
        before = world.job.watch.cases_skipped
        world.case(b"OK", hangs=values["kv.verb"] == 2, values=values)
        good += values["kv.verb"] == 1 and world.job.watch.cases_skipped > before
    given = {(item["field"], item["value"]) for item in qph.given_up(world.job.watch.hangs.export())}
    assert ("kv.verb", 2) in given and ("kv.verb", 1) not in given and good == 0


# --------------------------------------------------------------------------------------------------
# Failed TLS handshakes.
# --------------------------------------------------------------------------------------------------


def test_handshakes_that_fail_count_for_the_case_that_hung_the_target(tmp_path, monkeypatch):
    Clock.now = 1000.0
    monkeypatch.setattr(qpw, "time", types.SimpleNamespace(monotonic=lambda: Clock.now, sleep=lambda _seconds: None))
    monkeypatch.setattr(qpw, "listens", lambda _port: True)
    job = Watched(tmp_path, "a", Client(transport=TLS, silence_seconds=30), resume=False)
    blamed = []
    monkeypatch.setattr(qpw.qa_protocol_hangs, "open_connections", lambda _port, _proc: [])
    monkeypatch.setattr(qpw.qa_protocol_hangs, "stuck_case", lambda silent, _open, _own: blamed.append(list(silent)))
    job.watch._silent, job.watch._handshakes = [(7, "kv:[kv.key:7]", 4000)], 2
    job.watch._blame()
    assert blamed == [[(7, 4000), (0, 0), (0, 0)]]


def test_a_tls_target_hangs_only_after_enough_tries_to_blame_a_case(tmp_path, monkeypatch):
    Clock.now = 1000.0

    def _sleep(seconds):
        Clock.now += seconds
    monkeypatch.setattr(qpw, "time", types.SimpleNamespace(monotonic=lambda: Clock.now, sleep=_sleep))
    monkeypatch.setattr(qpw, "listens", lambda _port: True)
    job = Watched(tmp_path, "a", Client(transport=TLS, silence_seconds=30), resume=False)
    counted = []
    monkeypatch.setattr(job.watch, "_count_silence", lambda: counted.append(job.watch._handshakes))
    job.tracker.open_test_case("", "kv:[kv.key:1]", 1)
    job.tracker.current_connect_retries = 1
    for _ in range(4):  # each took the full five seconds
        assert counted == []
        job.session._restart_target(None)
        Clock.now += 5.5
    assert counted == [qph.LEAST_OPEN - 1]


# --------------------------------------------------------------------------------------------------
# State checks.
# --------------------------------------------------------------------------------------------------


class Keeper:
    """A UDP server that keeps one value. stalled: it reads on and answers nothing. hung: it does not even read."""

    def __init__(self):
        self.kept, self.stalled, self.hung, self.down = b"none", False, False, False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.02)
        self.port = port_of(self.sock)
        self.thread = in_thread(self.serve)

    def restart(self):
        self.kept, self.stalled, self.hung = b"none", False, False

    def serve(self):
        while not self.down:
            if self.hung:
                time.sleep(0.005)
                continue
            try:
                line, peer = self.sock.recvfrom(4096)
            except TimeoutError:
                continue
            if self.stalled:
                continue
            if line.startswith(b"SET "):
                self.kept = line[4:].strip()
            self.sock.sendto(self.kept if line.startswith(b"GET") else b"OK", peer)


@pytest.fixture
def checked(tmp_path, monkeypatch):
    for name, value in (("PAUSES", (0.01, 0.02)), ("CLOCK_SECONDS", 0.02), ("QUIET_SECONDS", 0.05), ("CONTROL_SECONDS", 0.1)):
        monkeypatch.setattr(qps, name, value)
    monkeypatch.setattr(qpx, "READ_SECONDS", 0.05)
    keeper = Keeper()

    class Starts(Client):
        def start(self, why, port, *, cancelled=None):
            keeper.restart()
            return super().start(why, port)
    job = Watched(tmp_path, "a", Starts(transport=UDP, silence_seconds=30), watch=False, resume=False)
    flag = {"name": "flag", "setup": [b"SET ready\n"], "ask": [b"GET\n"], "expect": b"ready", "every": 1}
    checks = qps.Checks(qps.checked([flag]), keeper.port, 0.2, job.store, job.out, UDP)
    job.watch = qpw.TargetWatch(job.client, job.tracker, job.session, job.store, keeper.port, lambda: False, checks)
    job.watch.install()
    job.watch.begin(iter(()), 60)

    def case(answer=b"", during=None):
        def _during():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.sendto(b"CASE", ("127.0.0.1", keeper.port))
            qpx.wait_until_read(keeper.port)
            if during is not None:
                during()
        return job.fuzz(answer, during=_during)
    yield types.SimpleNamespace(job=job, keeper=keeper, case=case, facts=checks.facts["flag"], tmp_path=tmp_path)
    keeper.down = True
    keeper.thread.join(2)
    keeper.sock.close()


def test_a_state_check_asks_a_udp_target(checked):
    for _ in range(4):
        checked.case()  # none has an answer, and nothing is wrong
    assert checked.facts["asked"] == 3 and checked.facts["found"] == 0 and checked.job.client.asked == []
    checked.case(during=lambda: setattr(checked.keeper, "kept", b"lost"))
    checked.case()
    assert checked.job.client.asked == ["state_changed"]
    finding, = report(checked.tmp_path, checked.job.end()[0])
    assert finding["rule_id"] == "target-state-changed-flag"
    opened = {frame.info()["connection"] for frame in records(checked.tmp_path) if frame.kind == qpr.OPEN}
    assert "UDPConnection" in opened and "TCPSocketConnection" not in opened


def test_a_udp_target_that_reads_on_but_no_longer_works_is_found(checked):
    checked.case()
    checked.case(during=lambda: setattr(checked.keeper, "stalled", True))
    checked.case()
    assert checked.job.client.asked == ["state_changed"]
    finding, = report(checked.tmp_path, checked.job.end()[0])
    assert (finding["rule_id"], finding["attribution"]["first_case"]) == ("target-state-silent-flag", 2)


def test_a_udp_target_that_no_longer_reads_is_left_to_the_rule_for_hangs(checked):
    checked.case()
    checked.case(during=lambda: setattr(checked.keeper, "hung", True))
    for _ in range(3):
        checked.case()
    assert checked.job.client.asked == [] and checked.facts["found"] == 0


def test_a_state_check_that_is_not_read_does_not_shift_the_blame(checked):
    checked.job.client.settings["silence_seconds"] = 0.3
    for _ in range(3):
        checked.case()
    stuck = checked.case(during=lambda: setattr(checked.keeper, "hung", True))
    for _ in range(20):
        if checked.job.client.asked:
            break
        checked.case()
    assert checked.job.client.asked == ["not_answering"] and checked.job.ends()[0][1] == stuck


def test_a_udp_target_that_answers_and_then_hangs_is_left_to_the_rule_for_hangs(checked):
    checked.job.client.settings["silence_seconds"] = 0.3
    for _ in range(3):
        checked.case(b"OK")
    stuck = checked.case(b"OK", during=lambda: setattr(checked.keeper, "hung", True))
    for _ in range(20):
        if checked.job.client.asked:
            break
        checked.case()
    assert checked.job.client.asked == ["not_answering"] and checked.job.ends()[0][1] == stuck
    assert checked.facts["found"] == 0


def test_state_checks_go_on_when_a_busy_udp_target_reads_again(checked):
    checked.case()
    checked.case(during=lambda: setattr(checked.keeper, "hung", True))
    checked.case()
    assert checked.job.watch._mute
    checked.keeper.hung = False
    checked.case()
    checked.case(during=lambda: setattr(checked.keeper, "kept", b"lost"))
    checked.case()
    assert checked.job.client.asked == ["state_changed"]


def test_a_slow_handshake_works_wherever_one_is_made(tcp, server_context):
    def _slow():
        for _ in range(3):
            conn = tcp.accept()[0]
            time.sleep(2.3)
            with contextlib.suppress(OSError):
                server_context.wrap_socket(conn, server_side=True).close()
    server, port = in_thread(_slow), port_of(tcp)
    assert qa_protocol._wait_for_port("127.0.0.1", port, 5, TLS) == ""
    conn = connected(TLS, port)
    conn.close()
    asked = []
    conn._connect = asked.append
    conn.open()
    conn._slowest = 0.1
    conn.open()
    assert asked == [5.0, 2.0]  # a hang is noticed sooner when handshakes are known to be fast

    def _fail(seconds):
        asked.append(seconds)
        raise Failed
    conn._connect = _fail
    for _ in range(4):
        with pytest.raises(Failed):
            conn.open()
    assert asked[2:] == [2.0, 2.0, 2.0, 5.0]  # but one that only became slower is still reached
    player = qprp.Player(port, lambda: False, lambda: False, transport=TLS)
    assert player._open(1)  # of a check of SPT the records do not say how long it took
    player.close()
    server.join(3)


@pytest.mark.parametrize("transport, host", [(UDP, "::1"), (UDP, "no.such.name.invalid"), (TLS, "::1")])
def test_a_host_that_cannot_be_used_ends_the_session_with_its_reason(transport, host, monkeypatch):
    def _lookup(*_args, **_more):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", _lookup)
    conn = qpx.connection(BOOFUZZ, transport, host, 9, OPTIONS)
    if transport is UDP and host != "::1":  # the kernel's own lookup, which needs a name server
        monkeypatch.setattr(qpx.Transport, "connect", _lookup)
    with pytest.raises(qpx.UnusableTargetError, match="."):
        conn.open()


def test_a_server_without_tls_ends_the_session_but_not_once_tls_worked(tcp):
    def _plain():
        for _ in range(2):
            with tcp.accept()[0] as conn:
                conn.recv(4096)
                conn.sendall(b"220 hello, this is no TLS\r\n")
    server = in_thread(_plain)
    conn = qpx.connection(BOOFUZZ, TLS, "127.0.0.1", port_of(tcp), OPTIONS)
    with pytest.raises(qpx.UnusableTargetError, match="Does the target speak TLS"):
        conn.open()
    conn._connected = True
    with pytest.raises(Failed):
        conn.open()
    server.join(2)


def test_the_first_reason_for_no_connection_is_shown_once(tcp, capsys):
    port = port_of(tcp)
    tcp.close()
    conn = qpx.connection(BOOFUZZ, TLS, "127.0.0.1", port, OPTIONS)
    for _ in range(2):
        with pytest.raises(Failed):
            conn.open()
    assert capsys.readouterr().out.count("no tls connection yet") == 1


def test_a_state_check_whose_handshake_failed_is_known_as_a_connection_of_spt(tcp, monkeypatch):
    monkeypatch.setattr(qpx, "HANDSHAKE_SECONDS", 0.2)
    check, = qps.checked([{"name": "echo", "ask": [b"A"]}])
    # It took the connection, so it is silent as a TCP server that hangs is, and not gone.
    assert qps.exchange(check, check.ask, port_of(tcp), 0.2, transport=TLS) == (b"",)
    check = check._replace(setup=(b"SET a",))
    monkeypatch.setattr(qps, "PAUSES", (0.01, 0.01))
    with pytest.raises(qps.UnusableError) as said:  # the setup is tried again, and then the target counts as silent
        qps.baseline(check, port_of(tcp), 0.2, transport=TLS)
    assert said.value.answer == (b"",) and len(qps.OWN_PORTS) >= 4
    tries = iter([qpx.HandshakeTimeoutError(), ConnectionRefusedError(), ConnectionRefusedError()])

    def _then_gone(*_args, **_more):
        raise next(tries)
    with monkeypatch.context() as patch:
        patch.setattr(qps.Transport, "connect", _then_gone)
        with pytest.raises(qps.UnusableError) as said:
            qps.baseline(check, 9, 0.2, transport=TLS)
    assert said.value.answer is None
    conn, peer = tcp.accept()
    conn.close()
    assert peer[1] in qps.OWN_PORTS  # so it is not taken for that of a case


def test_a_udp_target_that_hangs_in_the_last_case_is_found_at_the_end(checked):
    checked.case()
    stuck = checked.case(during=lambda: setattr(checked.keeper, "hung", True))
    checked.job.watch.finish(False)
    assert [end[:2] for end in checked.job.ends()] == [("silent", stuck)]


def test_a_stop_does_not_wait_for_a_udp_target_to_read_each_message(udp):
    check, = qps.checked([{"name": "quiet", "ask": [b"SET a"] * 8 + [b"GET a"]}])
    began = time.monotonic()
    known = (b"",) * 8 + (b"a",)
    qps.exchange(check, check.ask, port_of(udp), 2, known, until=began + 0.3, transport=UDP)
    assert time.monotonic() - began < 0.6


def test_a_slow_handshake_is_waited_for_by_a_state_check(tcp, server_context):
    def _slow():
        conn = tcp.accept()[0]
        time.sleep(0.5)
        with server_context.wrap_socket(conn, server_side=True) as inside:
            inside.sendall(b"re:" + inside.recv(10))
    server = in_thread(_slow)
    check, = qps.checked([{"name": "echo", "ask": [b"A"]}])
    assert qps.exchange(check, check.ask, port_of(tcp), 0.2, transport=TLS) == (b"re:A",)
    server.join(2)


def test_a_state_check_goes_inside_tls(tcp, server_context):
    server = serve_tls(tcp, server_context, lambda conn: [conn.sendall(b"re:" + line) for line in iter(lambda: conn.recv(100), b"")])
    check, = qps.checked([{"name": "echo", "ask": [b"A", b"B"]}])
    port = port_of(tcp)
    assert qps.exchange(check, check.ask, port, 0.5, transport=TLS) == (b"re:A", b"re:B")
    server.join(2)
    began, server = time.monotonic(), serve_tls(tcp, server_context, lambda conn: [conn.sendall(b"re:" + line) for line in iter(lambda: conn.recv(100), b"")])
    assert qps.exchange(check, check.ask, port, 0.5, (b"re:A", b"re:B"), transport=TLS) == (b"re:A", b"re:B")
    assert time.monotonic() - began < 0.4  # the known answer needs no wait for more
    server.join(2)


# --------------------------------------------------------------------------------------------------
# Replays.
# --------------------------------------------------------------------------------------------------


class UdpServer(of_replay.Server):
    """The replay tests' target on UDP. mute: words that get no answer. Each start has a socket of its own."""

    def __init__(self, act=lambda server, line: None):
        self.act, self.lines, self.ended, self.log, self.hung = act, [], None, [], False
        self.starts, self.at_start, self.down, self.port, self.sock = [], lambda server: None, False, 0, None
        self.open()

    def open(self):
        if self.sock is not None:
            # A thread that waits in recvfrom keeps the port until it returns.
            self.closing = True
            self.reader.join(2)
            self.sock.close()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(0.02)
        self.sock.bind(("127.0.0.1", self.port))
        self.port, self.closing = port_of(self.sock), False
        self.reader = in_thread(self.read, self.sock)

    def restart(self):
        super().restart()
        self.open()

    def read(self, sock):
        while not self.closing and not self.down:
            if self.hung:
                time.sleep(0.01)
                continue
            try:
                data, peer = sock.recvfrom(70000)
            except TimeoutError:
                continue
            except OSError:
                return
            self.lines.append(data.decode().strip())
            answer = self.act(self, self.lines[-1])
            if self.ended:
                sock.close()
                return
            if not self.hung and answer != b"":
                with contextlib.suppress(OSError):
                    sock.sendto(answer or b"OK\r\n", peer)


class TlsServer(of_replay.Server):
    context = None

    def serve(self, conn, lines):
        with contextlib.suppress(OSError):
            conn.settimeout(5)
            with self.context.wrap_socket(conn, server_side=True) as inside:
                super().serve(inside, lines)


class Again:
    def __init__(self, tmp_path, transport, server_class):
        self.tmp_path, self.transport, self.server_class, self.servers = tmp_path, transport, server_class, []
        self.job = of_replay.Job(tmp_path / "job")
        name = qpx.CONNECTION_CLASSES[transport.name].encode()
        frame = self.job.frame
        self.job.frame = lambda kind, body=b"", **fields: frame(kind, body.replace(b"TCPSocketConnection", name), **fields)

    def hang(self, case, first, unread=True):
        self.job.finding(qpf.NOT_ANSWERING_RULE, case, first=first, basis="silent")
        if unread:
            self.job.findings[-1]["attribution"]["unread_after"] = True

    def replay(self, act=lambda server, line: None, **options):
        self.server = self.server_class(act)
        self.servers.append(self.server)
        self.client = of_replay.Client(self.server, self.tmp_path / "runner")
        (self.tmp_path / "raw").mkdir(exist_ok=True)
        args = argparse.Namespace(**{"attempts": 1, "settle_seconds": 0.1, "pace": "fast", "port": self.server.port, **options})
        self.write()
        source = qprp.SourceJob(self.job.path, None)
        tried = qprp.Replay(self.client, source, args, self.tmp_path / "runner", self.tmp_path / "raw", lambda: False, self.transport)
        return [tried.finding(item) for item in source.findings]

    def write(self):
        self.job.write()
        path = self.job.path / "job-report.json"
        facts = json.loads(path.read_text())
        facts["campaign"]["transport"] = self.transport.name
        path.write_text(json.dumps(facts))


@pytest.fixture
def again(tmp_path, monkeypatch, server_context):
    made = []

    def _make(transport):
        TlsServer.context = server_context
        made.append(Again(tmp_path, transport, UdpServer if transport is UDP else TlsServer))
        return made[-1]
    monkeypatch.setattr(qprp, "ANSWER_SECONDS", 0.3)
    yield _make
    for one in made:
        for server in one.servers:
            server.down = True
            server.sock.close()


@pytest.mark.parametrize("transport", [UDP, TLS], ids=["udp", "tls"])
def test_a_crash_is_replayed(again, transport):
    world = again(transport)
    world.job.part((b"ARM\n", b"OK\r\n"), (b"PING\n", b"OK\r\n"), (b"FIRE\n", None)).finding("target-died-sigabrt", 3)
    said, = world.replay(of_replay.crash_on("FIRE", ["ARM"]), attempts=2)
    assert (said["verdict"], said["needs"], said["reproduced"]) == ("reproduced", "sequence", 2), said
    assert world.server.starts == [["FIRE"], *[["ARM", "PING", "FIRE"]] * 2, []]
    said, = world.replay()
    assert (said["verdict"], said["reason"]) == ("not_reproduced", "")


@pytest.mark.parametrize("transport", [UDP, TLS], ids=["udp", "tls"])
def test_a_failed_check_is_compared_by_its_answers(again, transport):
    world = again(transport)
    world.job.part((b"GET\n", b"ERR 1\r\n")).finding("check-internal-error", 1)
    assert world.replay(lambda server, line: b"ERR 1\r\n")[0]["verdict"] == "reproduced"
    assert world.replay(lambda server, line: b"ERR 2\r\n")[0]["verdict"] == "changed"


def test_a_tls_hang_is_told_by_an_answer(again):
    world = again(TLS)
    world.job.part((b"PING\n", b"OK\r\n"), (b"HANG\n", None)).finding(qpf.NOT_ANSWERING_RULE, 2, basis="silent")
    assert world.replay(of_replay.hang_on("HANG"))[0]["verdict"] == "reproduced"
    assert world.replay(lambda server, line: b"" if line == "HANG" else None)[0]["verdict"] == "not_reproduced"


def test_a_udp_hang_is_told_by_whether_the_target_reads(again):
    world = again(UDP)
    # No message of the campaign had an answer.
    world.job.part((b"PING\n", None), (b"HANG\n", None), (b"NEXT\n", None))
    world.hang(3, first=2)
    said, = world.replay(of_replay.hang_on("HANG"))
    assert (said["verdict"], said["needs"]) == ("reproduced", "case"), said
    # The same target without the bug says as little, and is not called hanging.
    said, = world.replay(lambda server, line: b"")
    assert (said["verdict"], said["reproduced"]) == ("not_reproduced", 0), said


def test_a_udp_target_that_never_reads_proves_no_hang(again):
    world = again(UDP)
    world.job.part((b"PING\n", None), (b"HANG\n", None))
    world.hang(2, first=2)

    def _never(server):
        server.hung = True
    world.server_class = lambda act: _at_start(UdpServer(act), _never)
    said, = world.replay()
    assert said["verdict"] == "not_replayable" and "does not read a message" in said["reason"], said


def _at_start(server, act):
    server.at_start = act
    return server


def test_a_silence_over_udp_needs_an_answered_message_to_compare_with(again):
    world = again(UDP)
    world.job.part((b"PING\n", None), (b"HANG\n", None))
    world.hang(2, first=2, unread=False)
    said, = world.replay(of_replay.hang_on("HANG"))
    assert said["verdict"] == "not_replayable" and "told from silence" in said["reason"]


def test_a_case_waits_until_the_last_one_was_read_but_its_own_messages_stay_together(udp, tmp_path, monkeypatch):
    waits = []
    player = qprp.Player(port_of(udp), lambda: False, lambda: False, transport=UDP)
    monkeypatch.setattr(player, "wait_until_read", lambda: waits.append(player.sent))
    parts = [(qpr.OPEN, b'{"connection":"UDPConnection"}', {}), *[(qpr.SEND, b"A\n", {"transferred": 2, "requested": 2})] * 2,
             (qpr.RECV, b"", {"requested": 10}), (qpr.SEND, b"A\n", {"transferred": 2, "requested": 2}), (qpr.CLOSE, b"{}", {})]
    path = tmp_path / "cases.spr"
    path.write_bytes(b"".join(qpr.encode_frame(kind, 6 * case + number, body, conn=case, case=case, **more)
                              for case in (1, 2) for number, (kind, body, more) in enumerate(parts, 1)))
    player.play(qpr.read_frames(path))
    assert player.finished and player.sent == 6 and waits == [0, 2, 3, 5]


def test_a_udp_message_to_a_target_that_is_gone_counts_as_unsent(udp, tmp_path):
    path = tmp_path / "one.spr"
    path.write_bytes(qpr.encode_frame(qpr.SEND, 1, b"A\n", conn=1, case=1, transferred=2, requested=2))
    frame, = qpr.read_frames(path)
    player = qprp.Player(port_of(udp), lambda: False, lambda: False, transport=UDP)
    assert player._open(1)
    udp.close()
    assert player._step(frame, True, True, False)
    assert (player.sent, player.unsent, player.unsent_of_case, player.cause_sent) == (0, 1, 1, 0)
    player.close()


def test_the_records_of_another_transport_are_not_replayed(again):
    world = again(UDP)
    world.job.part((b"A\n", b"OK\r\n")).finding("target-died-sigabrt", 1)
    world.write()
    path = world.job.path / "job-report.json"
    path.write_text(path.read_text().replace('"udp"', '"tls"'))
    with pytest.raises(qprp.NotReplayableError, match="not a TLS one"):
        source = qprp.SourceJob(world.job.path, None)
        qprp.Plan(source, source.findings[0])


def test_the_host_passes_the_transport_of_the_job_on(again):
    world = again(TLS)
    world.write()
    host = argparse.Namespace(from_job=world.job.path, from_state_dir=None)
    assert qpt._replay_words(host, []) == ["--port", "9000", "--protocol=demo", "--transport=tls"]
    path = world.job.path / "job-report.json"
    facts = json.loads(path.read_text())
    facts["campaign"]["tls_server_name"] = "db.example"
    path.write_text(json.dumps(facts))
    assert qpt._replay_words(host, [])[-1] == "--tls-server-name=db.example"
    for word in ("--transport=udp", "--tls-server-name"):
        with pytest.raises(qa_tools.QAToolError, match="from the job that it replays"):
            qpt._replay_words(host, [word])
    facts["campaign"]["transport"] = "--x"
    path.write_text(json.dumps(facts))
    with pytest.raises(qa_tools.QAToolError, match="transport is malformed"):
        qpt._replay_words(host, [])


# --------------------------------------------------------------------------------------------------
# The whole command, with a small boofuzz.
# --------------------------------------------------------------------------------------------------

UDP_TARGET = r'''
import os, socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[sys.argv.index("--port") + 1])))
while True:
    data, peer = sock.recvfrom(4096)
    number = int(data.split()[1])
    if number == DIES:
        os._exit(1)
    if number % 10 == 3:
        sock.sendto(b"ERR INTERNAL\r\n", peer)
'''


@pytest.fixture
def command(tmp_path):
    made = Command(tmp_path)
    path = tmp_path / "fake/boofuzz/__init__.py"
    path.write_text(path.read_text().replace(
        "class BoofuzzTargetConnectionFailedError(Exception): pass",
        "class BoofuzzTargetConnectionFailedError(Exception): pass\n    class BoofuzzTargetConnectionReset(Exception): pass"))
    (tmp_path / "campaign.py").write_text((tmp_path / "campaign.py").read_text().replace(
        'SESSION_OPTIONS = {', 'CONNECTION_OPTIONS = {"recv_timeout": 0.05}\nSESSION_OPTIONS = {'))
    return made


def test_a_udp_campaign_counts_its_failures_and_no_silence(command):
    (command.base / "target.py").write_text(UDP_TARGET.replace("DIES", "0"))
    code, _report, result, campaign = command.run("a", "--transport", "udp", "--max-cases", "15", "--state-dir", str(command.base / "state"))
    assert code == 0 and (campaign["transport"], campaign["test_case_count"], campaign["failure_count"]) == ("udp", 15, 2)
    command.check_schemas("a")
    assert [finding["occurrences"] for finding in result["findings"]] == [2] and "--transport udp" in campaign["replay_command"]
    assert campaign["recording"]["connection_class"] == "UDPConnection" and not campaign["target_unreachable"]
    sent = [frame.body() for frame in records(command.base) if frame.kind == qpr.SEND]
    assert sent == [b"SET %d secret-request\r\n" % number for number in range(1, 16)]
    # Another transport is another campaign.
    code, facts, *_ = command.run("b", "--transport", "tcp", "--max-cases", "15", "--resume", "--state-dir", str(command.base / "state"))
    assert code == 1 and facts["error_code"].startswith("RESUME") or "transport" in facts["message"]


def test_a_udp_target_that_dies_is_noticed_at_the_next_case(command):
    (command.base / "target.py").write_text(UDP_TARGET.replace("DIES", "7"))
    code, facts, result, campaign = command.run("a", "--transport", "udp", "--max-cases", "0", "--timeout", "3")
    assert code == 0 and facts["target_unreachable"] is True and campaign["test_case_count"] == 7
    assert qpf.UNREACHABLE_RULE in [finding["rule_id"] for finding in result["findings"]]


def test_a_target_with_the_wrong_transport_is_refused_with_a_hint(command, tcp):
    port = port_of(tcp)  # free for UDP only means nothing for TCP
    tcp.close()
    code, facts, *_ = command.run("a", "--transport", "udp", "--max-cases", "1", "--port", str(port))
    assert code == 1 and facts["error_code"] == "TARGET_START_FAILED" and "--transport tcp or tls may be meant" in facts["message"]


@pytest.mark.parametrize("words", [["--builtin-benign", "--transport", "udp"], ["--tls-server-name", "x", "--target-script", "t.py"]])
def test_options_that_contradict_each_other_are_refused(words, monkeypatch):
    monkeypatch.setenv("JOB_ID", "a")
    args = qa_protocol._parse_args(["run", *words])
    with pytest.raises(qa_tools.QAToolError) as caught:
        qa_protocol._validate_run_args(args)
    assert caught.value.code == "TRANSPORT_CONFLICT"
