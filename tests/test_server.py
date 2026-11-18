"""Server and client end to end, on a python-can virtual bus (no hardware).

The "node" is a second virtual bus on the server's channel: what the node
sends, the server's adapter receives, and the other way round.
"""

import socket
import threading
import time
import uuid
from http.client import HTTPConnection

import can
import pytest

from can_remote import IdFilter, RemoteError, RemoteServer
from can_remote.__main__ import main as server_main

WAIT_S = 2.0
# Short keepalive settings, so drop detection is quick in tests.
FAST = {"keepalive": 0.1, "timeout": 0.6}


class Harness:
    """A server on an ephemeral localhost port, served from a thread."""

    def __init__(self, channel, port=0, **options):
        options.setdefault("keepalive", 0.1)
        options.setdefault("client_timeout", 0.6)
        self.server = RemoteServer(
            host="127.0.0.1", port=port, interface="virtual", channel=channel,
            receive_own_messages=False, **options)
        self.port = self.server.server_port
        self.url = "ws://127.0.0.1:%d/" % self.port
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        args=(0.05,), daemon=True)
        self._thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(2.0)


@pytest.fixture
def channel():
    return "can_remote_test_%s" % uuid.uuid4().hex[:8]


@pytest.fixture
def make_server(channel):
    harnesses = []

    def make(**options):
        harness = Harness(channel, **options)
        harnesses.append(harness)
        return harness

    yield make
    for harness in harnesses:
        harness.close()


@pytest.fixture
def server(make_server):
    return make_server()


@pytest.fixture
def node(channel):
    bus = can.Bus(interface="virtual", channel=channel, receive_own_messages=False)
    yield bus
    bus.shutdown()


@pytest.fixture
def make_client():
    buses = []

    def make(url, **kwargs):
        for key, value in FAST.items():
            kwargs.setdefault(key, value)
        bus = can.Bus(interface="remote", channel=url, **kwargs)
        buses.append(bus)
        return bus

    yield make
    for bus in buses:
        bus.shutdown()


def msg(arb_id, data=b"\x01", extended=None):
    if extended is None:
        extended = arb_id > 0x7FF
    return can.Message(arbitration_id=arb_id, is_extended_id=extended, data=data)


def key(m):
    return (m.arbitration_id, m.is_extended_id, bytes(m.data))


def recv_all(bus, count, wait=WAIT_S, errors=None):
    """Receive up to count frames; RemoteErrors go to `errors` if given."""
    got = []
    deadline = time.monotonic() + wait
    while len(got) < count and time.monotonic() < deadline:
        try:
            m = bus.recv(0.05)
        except RemoteError as exc:
            if errors is None:
                raise
            errors.append(str(exc))
            continue
        if m is not None:
            got.append(m)
    return got


def drain_errors(bus, wait=0.5):
    errors = []
    recv_all(bus, 10**6, wait=wait, errors=errors)
    return errors


# ------------------------------------------------------------------ delivery


def test_both_directions_without_echo(server, node, make_client):
    client = make_client(server.url)
    sent = [msg(0x100 + n, bytes(range(n)), False) for n in range(9)]
    sent += [msg(0x18FF5000 + n, bytes(range(n)), True) for n in range(9)]
    for m in sent:
        node.send(m)
    assert [key(m) for m in recv_all(client, len(sent))] == [key(m) for m in sent]
    for m in sent:
        client.send(m)
    assert [key(m) for m in recv_all(node, len(sent))] == [key(m) for m in sent]
    assert client.recv(0.3) is None  # no echo


def test_one_bus_serves_several_clients(server, node, make_client):
    """Two clients at once (TUI and bench): the adapter is opened only once."""
    a = make_client(server.url)
    b = make_client(server.url)
    node.send(msg(0x123))
    assert [key(m) for m in recv_all(a, 1)] == [(0x123, False, b"\x01")]
    assert [key(m) for m in recv_all(b, 1)] == [(0x123, False, b"\x01")]

    # A's frame reaches the wire and B (as on a real bus), not A itself.
    a.send(msg(0x200, b"\xaa"))
    assert [key(m) for m in recv_all(node, 1)] == [(0x200, False, b"\xaa")]
    assert [key(m) for m in recv_all(b, 1)] == [(0x200, False, b"\xaa")]
    assert a.recv(0.3) is None


def test_client_config_is_ignored(server, node, make_client, channel):
    client = make_client(server.url, bitrate=1, fd=True)
    assert channel in client.channel_info
    node.send(msg(0x7))
    assert len(recv_all(client, 1)) == 1


def test_deprecated_bustype_becomes_interface():
    from can_remote.server import bus_config

    assert bus_config({"bustype": "pcan", "channel": "x"}) == {
        "interface": "pcan", "channel": "x"}
    assert bus_config({"bustype": "a", "interface": "b"}) == {"interface": "b"}


# ----------------------------------------------------------------- allowlist


def test_allowlist_is_enforced_by_the_server(make_server, node, make_client):
    server = make_server(allowed_ids=IdFilter.parse(["0x200", "0x18EF00F9"]))
    client = make_client(server.url)
    client.send(msg(0x200))
    client.send(msg(0x201))                 # refused
    client.send(msg(0x200, extended=True))  # same number, extended: refused
    client.send(msg(0x18EF00F9))
    got = recv_all(node, 4, wait=1.0)
    assert [key(m) for m in got] == [(0x200, False, b"\x01"),
                                     (0x18EF00F9, True, b"\x01")]
    errors = drain_errors(client)
    assert len(errors) == 2
    assert "0x201" in errors[0] and "allowlist" in errors[0]


def test_allowlist_applies_to_periodic_tasks(make_server, node, make_client):
    server = make_server(allowed_ids=IdFilter.parse(["0x200"]))
    client = make_client(server.url)
    client.send_periodic(msg(0x300), 0.01)
    assert recv_all(node, 1, wait=0.5) == []
    assert any("0x300" in e for e in drain_errors(client))


def test_read_only(make_server, node, make_client):
    server = make_server(allowed_ids=IdFilter())
    client = make_client(server.url)
    client.send(msg(0x200))
    assert recv_all(node, 1, wait=0.5) == []
    assert drain_errors(client)


# --------------------------------------------------------------------- token


def test_token_required(make_server, make_client, monkeypatch):
    server = make_server(token="s3cret")
    monkeypatch.delenv("CAN_REMOTE_TOKEN", raising=False)
    with pytest.raises(can.CanInitializationError, match="401"):
        make_client(server.url)
    with pytest.raises(can.CanInitializationError, match="401"):
        make_client(server.url, token="wrong")
    assert make_client(server.url, token="s3cret").is_connected
    monkeypatch.setenv("CAN_REMOTE_TOKEN", "s3cret")
    assert make_client(server.url).is_connected


def test_token_also_guards_the_trace_page(make_server):
    server = make_server(token="s3cret")
    conn = HTTPConnection("127.0.0.1", server.port, timeout=2)
    conn.request("GET", "/")
    assert conn.getresponse().status == 401


# -------------------------------------------------- periodic tasks and drops


def test_periodic_task_and_modify_data(server, node, make_client):
    client = make_client(server.url)
    task = client.send_periodic(msg(0x200, b"\x01"), 0.01)
    assert key(recv_all(node, 1)[0]) == (0x200, False, b"\x01")
    task.modify_data(msg(0x200, b"\x02"))  # upstream raised TypeError here
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        m = node.recv(0.1)
        if m is not None and bytes(m.data) == b"\x02":
            break
    else:
        pytest.fail("modified data never sent")
    task.stop()
    time.sleep(0.1)
    while node.recv(0.05) is not None:
        pass
    assert node.recv(0.2) is None


def test_silent_client_is_dropped_and_its_tasks_stop(server, node):
    """A vanished client (pulled cable) must not leave frames on the bus."""
    client = can.Bus(interface="remote", channel=server.url,
                     keepalive=0.1, timeout=0.6, reconnect=False)
    try:
        client.send_periodic(msg(0x200), 0.01)
        assert recv_all(node, 1)
        # Freeze the client: no pings, no reads, socket left open.
        client._stop.set()
        client._keepalive_thread.join(1.0)
        deadline = time.monotonic() + WAIT_S  # client_timeout is 0.6 s
        while server.server.clients and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.server.clients == []
        while node.recv(0.05) is not None:
            pass
        assert node.recv(0.3) is None
    finally:
        client._connected = False  # its socket is already dropped
        client.shutdown()


def test_abrupt_disconnect_stops_tasks(server, node):
    client = can.Bus(interface="remote", channel=server.url, **FAST)
    client.send_periodic(msg(0x200), 0.01)
    assert recv_all(node, 1)
    client.socket.shutdown(socket.SHUT_RDWR)  # as if the process died
    client._connected = False
    client.shutdown()
    deadline = time.monotonic() + WAIT_S
    while server.server.clients and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.server.clients == []
    while node.recv(0.05) is not None:
        pass
    assert node.recv(0.3) is None


def test_client_reconnects_after_server_restart(channel, node, make_client):
    first = Harness(channel)
    port = first.port
    client = make_client(first.url)
    node.send(msg(0x1))
    assert recv_all(client, 1)

    first.close()
    with pytest.raises(can.CanOperationError):
        recv_all(client, 1)
    assert client.state == can.BusState.ERROR
    with pytest.raises(can.CanOperationError):
        client.send(msg(0x2))

    second = Harness(channel, port=port)
    try:
        deadline = time.monotonic() + 10.0
        while not client.is_connected and time.monotonic() < deadline:
            try:
                client.recv(0.1)
            except can.CanOperationError:
                pass  # a failed attempt while the server was down
        assert client.is_connected
        assert client.state == can.BusState.ACTIVE
        node.send(msg(0x3))
        assert [key(m) for m in recv_all(client, 1)] == [(0x3, False, b"\x01")]
        client.send(msg(0x4))
        assert [key(m) for m in recv_all(node, 1)] == [(0x4, False, b"\x01")]
    finally:
        second.close()


def test_recv_timeout_is_honoured(server, make_client):
    client = make_client(server.url)
    t0 = time.monotonic()
    assert client.recv(0.3) is None
    assert 0.25 < time.monotonic() - t0 < 1.0


# ---------------------------------------------------------------- trace page


def test_trace_page_cannot_leave_web_dir(server):
    def get(path):
        conn = HTTPConnection("127.0.0.1", server.port, timeout=2)
        conn.request("GET", path)
        res = conn.getresponse()
        res.read()
        conn.close()
        return res.status

    assert get("/") == 200
    assert get("/../server.py") == 404
    assert get("/..%2f..%2fserver.py") == 404
    assert get("/../../../../../../Windows/win.ini") == 404


# ----------------------------------------------------------------------- CLI


def test_cli_refuses_network_address_without_token(monkeypatch, capsys):
    monkeypatch.delenv("CAN_REMOTE_TOKEN", raising=False)
    with pytest.raises(SystemExit):
        server_main(["-i", "virtual", "-c", "x", "-H", "0.0.0.0"])
    assert "without a token" in capsys.readouterr().err


def test_cli_rejects_read_only_with_allow():
    with pytest.raises(SystemExit):
        server_main(["-i", "virtual", "-c", "x", "--read-only", "--allow", "0x1"])


def test_cli_rejects_bad_allowlist(capsys):
    with pytest.raises(SystemExit):
        server_main(["-i", "virtual", "-c", "x", "--allow", "200"])
    assert "0x prefix" in capsys.readouterr().err


# ------------------------------------------------- refusals and listeners


def test_refusal_is_a_typed_error(make_server, make_client):
    from can_remote import TransmitRefusedError

    server = make_server(allowed_ids=IdFilter.parse(["0x200"]))
    client = make_client(server.url)
    client.send(msg(0x18FF0001))
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        try:
            client.recv(0.05)
        except TransmitRefusedError as exc:
            assert exc.arbitration_id == 0x18FF0001
            assert exc.is_extended_id is True
            assert "allowlist" in str(exc)
            break
    else:
        pytest.fail("no TransmitRefusedError")


def test_other_server_errors_stay_plain(channel):
    from can_remote import TransmitRefusedError
    from can_remote.protocol import remote_error

    error = remote_error("CAN bus read failed: adapter unplugged")
    assert isinstance(error, RemoteError)
    assert not isinstance(error, TransmitRefusedError)


def test_listeners_see_both_directions(make_server, node, make_client):
    seen = []
    server = make_server(listeners=[seen.append])
    client = make_client(server.url)
    node.send(msg(0x111))
    assert recv_all(client, 1)
    client.send(msg(0x222))
    assert recv_all(node, 1)
    time.sleep(0.1)
    assert [(m.arbitration_id, m.is_rx) for m in seen] == [
        (0x111, True), (0x222, False)]


def test_a_failing_listener_does_not_stop_the_bus(make_server, node, make_client):
    def broken(_msg):
        raise RuntimeError("disk full")

    server = make_server(listeners=[broken])
    client = make_client(server.url)
    node.send(msg(0x111))
    node.send(msg(0x112))
    assert len(recv_all(client, 2)) == 2
