"""Safety callbacks (can_remote.safety): watchdogs a client arms on the server.

No hardware: a python-can virtual bus, the server on an ephemeral localhost
port (test_server.Harness), keepalive 0.1 s, so the shortest link timeout the
server accepts is 0.2 s.
"""

import time

import can
import pytest

from can_remote import IdFilter, RemoteError, TransmitRefusedError
from can_remote.safety import (CAN, LINK, SafetyConfig, SafetyConfigError,
                               SafetySequence, SafetyStep, Watchdog)

from test_server import Harness, key, msg, recv_all  # noqa: F401  (fixtures below)
from test_server import channel, make_client, make_server, node, server  # noqa: F401

REQUEST_ID = 0x308F380  # the bench's activation message (Precharge_Request)
REQUEST_0 = bytes(8)  # its safe value in this test: every byte 0
PERIOD = 0.05


def _config(link=None, can_timeout=None, period=PERIOD, extra_steps=()):
    """A config whose sequences send REQUEST_0 at ``period``."""
    step = SafetyStep(msg(REQUEST_ID, REQUEST_0, True), period=period)
    return SafetyConfig(
        link=None if link is None else Watchdog(link, [step, *extra_steps]),
        can=None if can_timeout is None else Watchdog(can_timeout, [step]),
    )


def _frames(bus, wait, arb_id=REQUEST_ID):
    """The (time, data) of each ``arb_id`` frame ``bus`` receives in ``wait`` s."""
    got = []
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            m = bus.recv(0.02)
        except RemoteError:
            continue
        if m is not None and m.arbitration_id == arb_id:
            got.append((time.monotonic(), bytes(m.data)))
    return got


def _drain(bus, settle=0.1):
    """Throw away what ``bus`` has queued (frames sent before the sequence
    stopped, still in the virtual bus's queue), after ``settle`` s for a frame
    already on its way."""
    time.sleep(settle)
    while bus.recv(0) is not None:
        pass


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _kill(client):
    """Cut a client off without telling the server (no disarm): as a pulled
    cable or a crashed process would."""
    client._reconnect = False
    client._stop.set()  # its keepalive thread pings no more
    client.remote_protocol._ws.abort()


# -------------------------------------------------------------- arming


def test_arming_is_acknowledged_and_shown(server, make_client):
    client = make_client(server.url, safety=_config(link=0.3))
    assert client.safety_status["armed"] is True
    assert client.safety_status["watchdogs"] == {LINK: 0.3}
    assert server.server.safety.owner is not None


def test_a_sequence_outside_the_allowlist_refuses_the_connection(make_server):
    harness = make_server(allowed_ids=IdFilter.parse(["0x100"]))
    with pytest.raises(can.CanInitializationError, match="not in the server's allowlist"):
        can.Bus(interface="remote", channel=harness.url, keepalive=0.1, timeout=0.6,
                safety=_config(link=0.3))


def test_a_link_timeout_under_two_keepalives_is_refused(server):
    with pytest.raises(can.CanInitializationError, match="two keepalive periods"):
        can.Bus(interface="remote", channel=server.url, keepalive=0.1, timeout=0.6,
                safety=_config(link=0.15))


def test_one_client_owns_the_callbacks(server, make_client):
    make_client(server.url, safety=_config(link=0.3))
    with pytest.raises(can.CanInitializationError, match="owns the safety callbacks"):
        can.Bus(interface="remote", channel=server.url, keepalive=0.1, timeout=0.6,
                safety=_config(link=0.3))


@pytest.mark.parametrize(
    ("payload", "why"),
    [
        ({}, "at least one watchdog"),
        ({"watchdogs": {"wifi": {}}}, "unknown watchdogs"),
        ({"watchdogs": {"link": {"timeout": 0, "sequence": [{}]}}}, "positive"),
        ({"watchdogs": {"link": {"timeout": 1, "sequence": []}}}, "non-empty"),
        ({"watchdogs": {"link": {"timeout": True, "sequence": [{}]}}}, "number"),
        ({"watchdogs": {"can": {"timeout": 1, "sequence": [
            {"msg": {"arbitration_id": 1, "data": [256]}}]}}}, "list of bytes"),
        ({"watchdogs": {"can": {"timeout": 1, "sequence": [
            {"msg": {"arbitration_id": 1}, "period": 0.001}]}}}, "at least 0.01"),
        ({"watchdogs": {"can": {"timeout": 1, "sequence": [
            {"msg": {"arbitration_id": 1}, "every": 1}]}}}, "unknown keys"),
    ],
)
def test_bad_configs_are_refused(payload, why):
    with pytest.raises(SafetyConfigError, match=why):
        SafetyConfig.from_payload(payload)


def test_a_config_survives_the_protocol():
    config = _config(link=0.3, can_timeout=1.0)
    again = SafetyConfig.from_payload(config.to_payload())
    assert again.to_payload() == config.to_payload()
    assert again.ids() == {(REQUEST_ID, True)}


# ------------------------------------------------------- the link watchdog


def test_a_lost_client_gets_its_sequence_after_its_timeout(server, node, make_client):
    """The example of can-tools README TODO 8f: the bench PC's link is lost, so
    the server sends Precharge Request 0 at its period."""
    client = make_client(server.url, safety=_config(link=0.3), reconnect=False)
    lost_at = time.monotonic()
    _kill(client)
    frames = _frames(node, 1.0)
    assert frames, "the server sent no sequence"
    first = frames[0][0] - lost_at
    # Not before the timeout, from the last frame heard (a ping answered up to
    # one keepalive before the cut), and soon after it.
    assert 0.3 - 0.1 <= first <= 0.3 + 0.25, first
    assert all(data == REQUEST_0 for _t, data in frames)
    gaps = [b[0] - a[0] for a, b in zip(frames, frames[1:])]
    assert gaps and max(gaps) < 3 * PERIOD and sum(gaps) / len(gaps) == pytest.approx(
        PERIOD, abs=0.02)
    assert server.server.safety.fired == LINK


def test_a_live_client_never_fires_it(server, node, make_client):
    client = make_client(server.url, safety=_config(link=0.3))
    assert _frames(node, 1.0) == []
    assert client.safety_status["armed"] and server.server.safety.fired is None


def test_a_clean_shutdown_disarms(server, node, make_client):
    client = make_client(server.url, safety=_config(link=0.3))
    client.shutdown()
    assert _wait_for(lambda: server.server.safety.config is None)
    assert _frames(node, 0.8) == []


def test_firing_stops_the_owners_tasks_and_blocks_its_ids(server, node, make_client):
    owner = make_client(server.url, safety=_config(link=0.3), reconnect=False)
    other = make_client(server.url)
    task = owner.send_periodic(msg(REQUEST_ID, b"\x01" * 8, True), PERIOD)
    assert _wait_for(lambda: any(d == b"\x01" * 8 for _t, d in _frames(node, 0.2)))
    del task
    _kill(owner)
    assert _wait_for(lambda: server.server.safety.fired == LINK)
    # Only the sequence's Request 0 is on the bus now, not the owner's task.
    assert {d for _t, d in _frames(node, 0.5)} == {REQUEST_0}
    other.send(msg(REQUEST_ID, b"\x01" * 8, True))
    errors = []
    recv_all(other, 10**6, wait=0.5, errors=errors)
    assert any("safe shutdown sequence sends it" in e for e in errors), errors
    assert any(e.startswith("safety: link watchdog fired") for e in errors), errors


def test_a_client_that_arms_again_takes_over(server, node, make_client):
    owner = make_client(server.url, safety=_config(link=0.3), reconnect=False)
    _kill(owner)
    assert _wait_for(lambda: server.server.safety.fired == LINK)
    assert _frames(node, 0.3)
    successor = make_client(server.url, safety=_config(link=0.3))
    assert successor.safety_status["armed"] and server.server.safety.fired is None
    _drain(node)
    assert _frames(node, 0.6) == []
    successor.send(msg(REQUEST_ID, b"\x02" * 8, True))  # its ID is free again
    assert [d for _t, d in _frames(node, 0.5)] == [b"\x02" * 8]


def test_a_client_that_reconnects_arms_again_and_takes_over(server, node, make_client):
    client = make_client(server.url, safety=_config(link=0.3))
    client.remote_protocol._ws.abort()  # the link drops; the client lives on
    assert _wait_for(lambda: server.server.safety.fired == LINK)
    assert _frames(node, 0.2)
    # Its next recv() reconnects, which arms the callbacks again.
    assert _wait_for(lambda: _recv_quietly(client) or client.is_connected, timeout=5.0)
    assert client.safety_status["armed"] and server.server.safety.fired is None
    _drain(node)
    assert _frames(node, 0.5) == []


def _recv_quietly(bus):
    try:
        bus.recv(0.05)
    except can.CanError:
        pass
    return False


# -------------------------------------------------------- the CAN watchdog


def test_a_silent_adapter_fires_the_can_watchdog(server, node, make_client):
    client = make_client(server.url, safety=_config(can_timeout=0.3))
    heard = time.monotonic()
    while time.monotonic() - heard < 0.8:  # the node talks: nothing fires
        node.send(msg(0x100))
        time.sleep(0.05)
    assert server.server.safety.fired is None
    silent_from = time.monotonic()
    frames = _frames(node, 1.0)
    assert frames and 0.3 - 0.05 <= frames[0][0] - silent_from <= 0.3 + 0.25
    errors = []
    recv_all(client, 10**6, wait=0.3, errors=errors)
    assert any(e.startswith("safety: can watchdog fired") for e in errors), errors
    assert client.is_connected  # the link is fine: the client stays


def test_the_owner_disarming_stops_a_can_sequence(server, node, make_client):
    client = make_client(server.url, safety=_config(can_timeout=0.3))
    assert _wait_for(lambda: server.server.safety.fired == CAN)
    client.safety_disarm()
    assert _wait_for(lambda: server.server.safety.sequence is None)
    _drain(node)
    assert _frames(node, 0.4) == []


# --------------------------------------------------------- require_safety


def test_require_safety_refuses_a_client_that_has_not_armed(make_server, node,
                                                            make_client):
    harness = make_server(require_safety=True)
    plain = make_client(harness.url)
    plain.send(msg(0x123))
    with pytest.raises(TransmitRefusedError, match="needs safety callbacks armed"):
        recv_all(plain, 1, wait=1.0)
    armed = make_client(harness.url, safety=_config(link=0.3))
    armed.send(msg(0x123))
    assert [key(m) for m in recv_all(node, 1)] == [(0x123, False, b"\x01")]


# ---------------------------------------------------------- the sequence


def test_a_sequence_keeps_its_delays_periods_and_durations():
    sent = []
    steps = [
        SafetyStep(msg(0x1, b"\x01"), period=None),  # once, at once
        SafetyStep(msg(0x2, b"\x02"), period=0.05, delay=0.1, duration=0.2),
    ]
    t0 = time.monotonic()
    seq = SafetySequence(steps, lambda m: sent.append((time.monotonic() - t0,
                                                      m.arbitration_id)))
    seq.start()
    time.sleep(0.6)
    seq.stop()
    ones = [t for t, i in sent if i == 0x1]
    twos = [t for t, i in sent if i == 0x2]
    assert len(ones) == 1 and ones[0] < 0.05
    assert twos and twos[0] == pytest.approx(0.1, abs=0.04)
    assert twos[-1] < 0.1 + 0.2 + 0.04 and 3 <= len(twos) <= 5
    assert not seq.running  # every step ended: the thread ends by itself


def test_a_bus_that_refuses_frames_does_not_stop_the_sequence():
    calls = []

    def send(m):
        calls.append(m)
        raise can.CanOperationError("bus off")

    seq = SafetySequence([SafetyStep(msg(0x1), period=0.02)], send)
    seq.start()
    time.sleep(0.2)
    seq.stop()
    assert len(calls) >= 5 and seq.failed == len(calls) and seq.sent == 0
