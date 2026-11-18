CAN over network bridge for Python
==================================

Creates a CAN over TCP/IP bridge for use with python-can_.


Installation
------------

Install using pip::

    $ pip install python-can-remote


Usage
-----

Start server from command line::

    $ python -m can_remote --interface=virtual --channel=0 --bitrate=500000

Serve a network instead of only this PC, with a token and a transmit
allowlist (see `EVT fork changes`_)::

    $ set CAN_REMOTE_TOKEN=<shared secret>
    $ python -m can_remote -i pcan -c PCAN_USBBUS1 -b 500000 -H 192.168.1.20 --allow 0x200,0x18EF00F9

Create python-can bus:

.. code-block:: python

    import can

    # Create a connection to server. The token can also come from
    # $CAN_REMOTE_TOKEN.
    bus = can.Bus('ws://localhost:54701/', interface='remote', token=None)

    # Send messages
    msg = can.Message(arbitration_id=0x12345, data=[1,2,3,4,5,6,7,8])
    bus.send(msg)

    # Receive messages
    msg2 = bus.recv(1)
    print(msg2)

    # Disconnect
    bus.shutdown()


Web interface
-------------

There is also a basic web interface for inspecting the CAN traffic
using a browser.
It is available on the same address using HTTP, e.g. http://localhost:54701/.


Web interface access needs the server to run without a token: browsers cannot
send the ``Authorization`` header on a WebSocket.


EVT fork changes
----------------

This is EVT Batteries' fork (branch ``feat/evt-bench-server``). Compared with
upstream 64c5bce:

* **One bus, many clients.** The server opens the adapter once at start-up and
  fans every received frame out to all clients (one queue each; a client that
  falls 100,000 frames behind is disconnected rather than silently losing
  frames). A frame one client transmits is also shown to the other clients,
  as on a real bus, but never echoed to the sender. What a client asks for in
  its bus request is logged and ignored.
* **Transmit allowlist on the server** (``--allow``, ``--allow-file``,
  ``--read-only``; ``can_remote.IdFilter``). One-shot and periodic frames
  outside it are dropped and reported to the client as an error. IDs are hex
  with ``0x``; standard and extended IDs are kept apart (``std:``/``ext:``).
  Without any of these options every ID is allowed, as upstream.
* **Refusals are typed**: the client raises ``can_remote.TransmitRefusedError``
  (a ``RemoteError`` with ``arbitration_id`` and ``is_extended_id``) from
  ``recv()`` for each refused frame, so callers can count refusals apart
  from bus errors.
* **Frame listeners**: ``RemoteServer(listeners=[...])`` calls each listener
  with every frame on the bus, received or transmitted by a client
  (``is_rx`` False), e.g. to log the whole bus to BLF.
* **Who may connect.** The server listens on 127.0.0.1 by default. A
  non-local ``-H`` needs a token (``$CAN_REMOTE_TOKEN``, ``--token-file`` or
  ``--token``; clients send ``Authorization: Bearer``) or an explicit
  ``--no-auth``. A token travels in clear text without TLS (``-C``/``-K``).
* **Keepalive and drops.** Both ends ping every second. The server drops a
  client it has not heard from for ``--client-timeout`` (5 s) seconds and
  stops the periodic tasks it started. The client reports a lost connection
  as ``can.CanOperationError`` with ``state == BusState.ERROR``, then
  reconnects with back-off (0.5 s to 5 s). Periodic tasks are not restarted
  after a reconnect.
* **Fixes.** ``interface`` instead of the deprecated ``bustype`` (removed in
  python-can 5.0); ``CyclicSendTask.modify_data`` no longer raises
  ``TypeError``; the trace page no longer serves files outside ``web/``
  (``GET /../..`` path traversal); a handshake failure raises
  ``can.CanInitializationError`` instead of ``AssertionError``; ``recv()``
  honours its timeout when a ping arrives; a failed transmit or periodic
  task is reported to the client instead of closing the connection.
* Requires python-can 4.2 or later and Python 3.9 or later.

Tests: ``pip install -e .[test]`` then ``python -m pytest tests``.


.. _python-can: https://python-can.readthedocs.org/en/stable/
