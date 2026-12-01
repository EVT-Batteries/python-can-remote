"""Regression tests for the review of the network-int merge (2026-11-30).

Each test names the finding it covers (REVIEW-NET<n>, can-tools
docs/REVIEW_network-int_2026-11-30.md). No hardware: a python-can virtual bus,
the server on an ephemeral localhost port.
"""

import json
import socket
import threading
import time

import can
import pytest

from can_remote import RemoteServer, TransmitRefusedError
from can_remote import client as client_module
from can_remote.server import CLOCK_CREEP, ClientSession, SendTimeCheck
from can_remote.websocket import WebSocket

from test_server import Harness, key, msg, recv_all  # noqa: F401  (fixtures below)
from test_server import channel, make_client, make_server, node, server  # noqa: F401


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


# ------------------------------------------- REVIEW-NET1: abort discards data


def test_abort_resets_and_discards_unsent_data():
    """abort() resets the connection: what the OS still held unsent is thrown
    away instead of reaching the peer later (a stale command after a cable
    was plugged back in)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    sender = socket.create_connection(listener.getsockname())
    peer, _ = listener.accept()
    listener.close()
    try:
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        # Fill the peer's window and the sender's buffer: the peer does not read.
        sender.setblocking(False)
        sent = 0
        chunk = b"x" * 1024
        stalled_since = None
        while True:
            try:
                sent += sender.send(chunk)
                stalled_since = None
            except BlockingIOError:
                if stalled_since is None:
                    stalled_since = time.monotonic()
                elif time.monotonic() - stalled_since > 0.3:
                    break
                time.sleep(0.01)
        sender.setblocking(True)
        WebSocket(None, "can.json.v1", sock=sender).abort()
        assert sender.fileno() == -1  # closed, not only shut down

        received = 0
        peer.settimeout(2.0)
        try:
            while True:
                data = peer.recv(65536)
                if not data:
                    break
                received += len(data)
        except ConnectionResetError:
            pass
        assert received < sent
    finally:
        peer.close()
        sender.close()


def test_abort_wakes_a_reader_blocked_in_another_thread():
    """abort() is called when a peer stops answering; the thread waiting on
    the socket must wake up (closing alone does not do that everywhere)."""
    a, b = socket.socketpair()
    ws = WebSocket(None, "can.json.v1", sock=a)
    outcome = []

    def reader():
        try:
            if ws.wait(None):
                ws.read()
            outcome.append("returned")
        except Exception as exc:  # what a caller sees: closed/OSError
            outcome.append(type(exc).__name__)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    time.sleep(0.2)
    try:
        ws.abort()
        thread.join(2.0)
        assert not thread.is_alive()
        assert outcome and outcome[0] in ("WebsocketClosed", "OSError",
                                          "ConnectionResetError",
                                          "ConnectionAbortedError")
    finally:
        b.close()


def test_wait_on_an_aborted_websocket_raises_closed():
    """A reader that wakes after abort() gets WebsocketClosed, not ValueError
    from select() on a closed socket (which escaped RemoteBus.recv)."""
    from can_remote.websocket import WebsocketClosed

    a, b = socket.socketpair()
    try:
        ws = WebSocket(None, "can.json.v1", sock=a)
        ws.abort()
        with pytest.raises(WebsocketClosed):
            ws.wait(0.1)
    finally:
        b.close()


# -------------------------------------- REVIEW-NET2: adapter echoes not looped


def test_adapter_echo_is_not_returned_to_the_sender(channel, node, make_client):
    """An adapter that echoes transmitted frames (gs_usb always; virtual with
    receive_own_messages) must not hand a client its own frame as received:
    the protocol does not carry is_rx, so the bench would latch a TX
    ownership conflict on its own ID."""
    server = RemoteServer(host="127.0.0.1", port=0, interface="virtual",
                          channel=channel, receive_own_messages=True,
                          keepalive=0.1, client_timeout=0.6)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,),
                              daemon=True)
    thread.start()
    seen = []
    server.shared_bus.listeners.append(seen.append)
    try:
        url = "ws://127.0.0.1:%d/" % server.server_port
        a = make_client(url)
        b = make_client(url)
        a.send(msg(0x200, b"\xaa"))
        assert [key(m) for m in recv_all(node, 1)] == [(0x200, False, b"\xaa")]
        # B sees it once (the server's copy), A never.
        assert [key(m) for m in recv_all(b, 5, wait=0.5)] == [(0x200, False, b"\xaa")]
        assert a.recv(0.3) is None
        assert len([m for m in seen if m.arbitration_id == 0x200]) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2.0)


# -------------------------------------------- REVIEW-NET3: late frames refused


def test_send_time_check_follows_drift_but_not_a_late_burst():
    now = [100.0]
    check = SendTimeCheck(client_clock=5.0, clock=lambda: now[0])  # offset 95
    now[0] += 0.002
    assert check.lateness(now[0] - 95.0) == pytest.approx(0.0, abs=1e-9)
    # An hour of 100 ppm drift (server clock faster) is never taken as lateness.
    for _ in range(3600):
        now[0] += 1.0
        client_time = now[0] - 95.0 - 1e-4 * (now[0] - 100.0)
        assert check.lateness(client_time) < 1e-3
    # A frame sent 2 s ago arrives now: 2 s late.
    assert check.lateness(now[0] - 95.0 - 0.36 - 2.0) == pytest.approx(2.0, abs=0.01)
    assert CLOCK_CREEP > 1e-4


def test_late_frame_is_refused_fresh_one_sent(make_server, node, make_client):
    server = make_server(max_tx_age=0.5)
    client = make_client(server.url)
    client.send(msg(0x200, b"\x01"))
    assert [key(m) for m in recv_all(node, 1)] == [(0x200, False, b"\x01")]

    # What TCP delivers after a 2 s outage: a frame stamped 2 s before now.
    late = msg(0x200, b"\x02")
    late.timestamp = time.monotonic() - 2.0
    client.remote_protocol.send_msg(late)
    with pytest.raises(TransmitRefusedError) as refused:
        recv_all(client, 1, wait=1.0)
    assert refused.value.arbitration_id == 0x200
    assert "late" in str(refused.value)
    assert recv_all(node, 1, wait=0.3) == []

    client.send(msg(0x200, b"\x03"))
    assert [key(m) for m in recv_all(node, 1)] == [(0x200, False, b"\x03")]


def test_late_periodic_start_is_refused(make_server, node, make_client,
                                        monkeypatch):
    server = make_server(max_tx_age=0.5)
    client = make_client(server.url)
    real = time.monotonic
    monkeypatch.setattr(client_module.time, "monotonic", lambda: real() - 2.0)
    client.send_periodic(msg(0x201), 0.02)
    monkeypatch.undo()
    with pytest.raises(TransmitRefusedError):
        recv_all(client, 1, wait=1.0)
    assert recv_all(node, 1, wait=0.3) == []


def test_client_without_send_times_cannot_transmit(make_server, node,
                                                   make_client, monkeypatch):
    """Upstream clients send no clock: with max_tx_age set, refuse them."""
    def old_request(self, config):
        self.send("bus_request", {"config": config})

    monkeypatch.setattr(client_module.RemoteClientProtocol, "send_bus_request",
                        old_request)
    server = make_server(max_tx_age=0.5)
    client = make_client(server.url)
    client.send(msg(0x200))
    with pytest.raises(TransmitRefusedError) as refused:
        recv_all(client, 1, wait=1.0)
    assert "no send time" in str(refused.value)
    assert recv_all(node, 1, wait=0.3) == []


def test_without_max_tx_age_old_stamps_still_pass(server, node, make_client):
    """The default stays upstream's: no age check."""
    client = make_client(server.url)
    old = msg(0x200)
    old.timestamp = 0.0
    client.remote_protocol.send_msg(old)
    assert [key(m) for m in recv_all(node, 1)] == [(0x200, False, b"\x01")]


def test_send_does_not_change_the_callers_message(server, node, make_client):
    client = make_client(server.url)
    m = msg(0x200)
    m.timestamp = 12.5
    client.send(m)
    assert m.timestamp == 12.5
    assert recv_all(node, 1)


# ------------------------------------------- REVIEW-NET4: slow client dropped


class _SlowWebSocket(object):
    """A connection whose every send takes `delay` seconds (a slow link)."""

    protocol = "can.json.v1"

    def __init__(self, delay):
        self.delay = delay
        self.closed = False
        self.aborted = threading.Event()
        self.last_rx = time.monotonic()
        self._handshake = True

    def wait(self, timeout=None):
        if self._handshake:
            return True
        time.sleep(timeout or 0)
        return False

    def read(self):
        self._handshake = False
        return json.dumps({"type": "bus_request",
                           "payload": {"config": {}, "clock": time.monotonic()}})

    def send(self, data):
        if self.aborted.is_set():
            raise OSError("aborted")
        time.sleep(self.delay)

    def ping(self):
        self.send(b"")

    def abort(self):
        self.closed = True
        self.aborted.set()


class _NoBus(object):
    channel_info = "test"

    def attach(self, session):
        pass

    def detach(self, session):
        pass


def test_client_falling_behind_max_lag_is_disconnected():
    ws = _SlowWebSocket(delay=0.1)
    session = ClientSession(_NoBus(), ws, max_lag=0.3, keepalive=10.0)
    session._send_thread.start()
    try:
        for n in range(20):
            session.deliver(msg(0x100 + n))
        assert ws.aborted.wait(2.0)
    finally:
        session.running = False


def test_without_max_lag_a_slow_client_stays():
    ws = _SlowWebSocket(delay=0.05)
    session = ClientSession(_NoBus(), ws, keepalive=10.0)
    session._send_thread.start()
    try:
        for n in range(10):
            session.deliver(msg(0x100 + n))
        assert not ws.aborted.wait(0.8)
    finally:
        session.running = False


def test_no_periodic_task_starts_after_stop():
    """server_close() stops a session from another thread while it may be
    starting a periodic task: that task must not outlive the session."""
    started = []

    class Bus(_NoBus):
        def send_periodic(self, *args, **kwargs):
            started.append(args)
            raise AssertionError("must not start")

    ws = _SlowWebSocket(delay=0.0)
    session = ClientSession(Bus(), ws)
    session.stop()
    payload = {"msg": {"arbitration_id": 0x200, "is_extended_id": False,
                       "data": [1]}, "period": 0.1, "duration": None,
               "clock": time.monotonic()}
    session._start_periodic(payload)
    assert started == []
    assert session._send_tasks == {}


# ------------------------------------------------ REVIEW-NET5: client threads


def test_failure_on_an_old_connection_leaves_the_new_one(server, make_client):
    client = make_client(server.url)
    current = client.remote_protocol
    client._lost("old send failed", protocol=object())
    assert client.is_connected
    assert client.remote_protocol is current
    assert not current._ws.closed


def test_reconnect_finishing_after_shutdown_is_dropped(server, make_client):
    client = make_client(server.url)
    assert _wait_for(lambda: len(server.server.clients) == 1)
    client.shutdown()
    client._connect()  # a reconnect that was already under way
    assert not client.is_connected
    assert _wait_for(lambda: len(server.server.clients) == 0)


def test_can_filters_apply_on_the_client(server, node, make_client):
    client = make_client(server.url,
                         can_filters=[{"can_id": 0x123, "can_mask": 0x7FF,
                                       "extended": False}])
    node.send(msg(0x100))
    node.send(msg(0x123))
    node.send(msg(0x101))
    got = recv_all(client, 3, wait=0.8)
    assert [m.arbitration_id for m in got] == [0x123]


def test_recv_without_reconnect_waits_out_its_timeout(channel, node):
    harness = Harness(channel)
    bus = can.Bus(interface="remote", channel=harness.url, reconnect=False,
                  keepalive=0.1, timeout=0.6)
    try:
        harness.close()
        with pytest.raises(can.CanOperationError):
            while True:
                bus.recv(0.1)  # until the drop is noticed
        start = time.monotonic()
        with pytest.raises(can.CanOperationError):
            bus.recv(0.3)
        assert time.monotonic() - start >= 0.25
    finally:
        bus.shutdown()
